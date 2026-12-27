// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Codes the arrays of a packed half, so that frequent bytes need fewer bits.
//
//   5 bytes     kind 2 (4 bits), unpacked size less 1 (18 bits), size of the rest (18 bits)
//   bits        the length of the code of each byte value, at most 11 bits
//   2 bytes     size of the first stream
//   streams     the codes of the bytes 0, 3, 6 ..., then of 2, 5, 8 ..., then of 1, 4, 7 ... in reverse
//
// An array with only one byte value has 8 bytes: the first 5 and the value.
#nullable enable
using System;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Finds the codes for an array.</summary>
internal static class KrakenHuffmanArrayEncoder
{
    /// <summary>Arrays with at most this many bytes are not coded.</summary>
    public const int LongestStored = 32;

    /// <summary>The same for the literals. They are coded from 32 bytes on.</summary>
    public const int LongestStoredLiterals = 31;

    /// <summary>Size of the bytes in front of a stored array.</summary>
    public const int StoredHeader = 3;

    /// <summary>Longest code in bits.</summary>
    internal const int MaxCodeLength = 11;

    private const int Values = 256;

    /// <summary>Counts the bytes of an array, separately for its three streams.</summary>
    public static int[] Count(ReadOnlySpan<byte> data)
    {
        int[] counts = new int[3 * Values];
        Span<int> first = counts.AsSpan(0, Values), second = counts.AsSpan(Values, Values), third = counts.AsSpan(2 * Values, Values);
        int i = 0;
        for (; i + 2 < data.Length; i += 3)
        {
            first[data[i]]++;
            second[data[i + 1]]++;
            third[data[i + 2]]++;
        }
        if (i < data.Length)
            first[data[i]]++;
        if (i + 1 < data.Length)
            second[data[i + 1]]++;
        return counts;
    }

    /// <summary>
    /// A quick estimate of the size of a coded array in bits: the ideal length of all codes, and the counts
    /// of all byte values with the gaps between them.
    /// </summary>
    /// <param name="counts">The counts of <see cref="Count"/>.</param>
    /// <param name="size">Size of the array.</param>
    public static int EstimateBits(int[] counts, int size)
    {
        long factor = 0x40000000 / size, bits = 0;
        int header = 0, gap = 1;
        for (int i = 0; i < Values; i++)
        {
            int count = counts[i] + counts[i + Values] + counts[i + 2 * Values];
            if (count == 0)
            {
                gap++;
                continue;
            }
            bits += (long)count * BitsOfShare[(int)(count * factor >> 17)];
            header += KrakenBitWriter.BitsOfNumber(count) + KrakenBitWriter.BitsOfNumber(gap);
            gap = 1;
        }
        return (int)(bits >> 13) + header + KrakenBitWriter.BitsOfNumber(gap);
    }

    /// <summary>
    /// The ideal length of a code in 1/8192 bit. The index is the share of the byte value in 1/8192, rounded down.
    /// Rare values have the index 0.
    /// </summary>
    private static readonly int[] BitsOfShare = CreateBitsOfShare();

    private static int[] CreateBitsOfShare()
    {
        int[] bits = new int[8193];
        for (int i = 1; i < bits.Length; i++)
            bits[i] = (int)Math.Round(8192 * Math.Log2(8192.0 / i));

        // The official packer counts a little more than 14.2 bits for a rare value. The exact number decides
        // whether literals are stored as differences.
        bits[0] = bits[1] + 10_000;
        return bits;
    }

    /// <summary>Finds the codes for an array.</summary>
    /// <param name="counts">The counts of <see cref="Count"/>.</param>
    /// <param name="size">Size of the array.</param>
    /// <param name="quick">
    /// True for the quick way to keep the codes within 11 bits. It is good enough to compare results.
    /// </param>
    public static KrakenArrayCode CreateCode(int[] counts, int size, bool quick)
    {
        Span<int> all = stackalloc int[Values];
        Span<byte> values = stackalloc byte[Values];
        int used = 0;
        for (int i = 0; i < Values; i++)
        {
            all[i] = counts[i] + counts[i + Values] + counts[i + 2 * Values];
            if (all[i] > 0)
                values[used++] = (byte)i;
        }
        if (used == 1)
            return new KrakenArrayCode(size, values[0]);

        byte[] lengths = new byte[Values];
        FindCodeLengths(all, values[..used], size, quick, lengths);
        return new KrakenArrayCode(size, lengths, counts);
    }

    /// <summary>Finds the lengths of the codes.</summary>
    /// <param name="counts">How often each byte value occurs.</param>
    /// <param name="values">The byte values that occur, rising.</param>
    /// <param name="size">Size of the array.</param>
    /// <param name="quick">See <see cref="CreateCode"/>.</param>
    /// <param name="result">Gets the lengths. Values that don't occur keep a length of 0.</param>
    private static void FindCodeLengths(ReadOnlySpan<int> counts, Span<byte> values, int size, bool quick, Span<byte> result)
    {
        int n = values.Length;
        Span<int> sorted = stackalloc int[n], lengths = stackalloc int[n];
        for (int i = 0; i < n; i++)
            sorted[i] = counts[values[i]];
        if (size > ushort.MaxValue)
            Scale(sorted, size);
        SortByCount(sorted, values);

        sorted.CopyTo(lengths);
        FindIdealLengths(lengths);
        if (lengths[0] > MaxCodeLength)
        {
            if (quick)
                LimitQuickly(sorted, lengths);
            else
                Limit(sorted, lengths);
        }
        for (int i = 0; i < n; i++)
            result[values[i]] = (byte)lengths[i];
    }

    /// <summary>Lowers the counts so that their sum is at most 65,535. None of them becomes 0.</summary>
    private static void Scale(Span<int> counts, int size)
    {
        float factor = (float)ushort.MaxValue / size;
        int sum = 0, most = 0;
        for (int i = 1; i < counts.Length; i++)
        {
            if (counts[i] > counts[most])
                most = i;
        }
        foreach (ref int count in counts)
        {
            count = Math.Max(1, (int)(count * factor + 0.5f));
            sum += count;
        }
        if (sum > ushort.MaxValue)
            counts[most] -= sum - ushort.MaxValue;
    }

    /// <summary>Sorts the values by their counts, the rarest first.</summary>
    private static void SortByCount(Span<int> counts, Span<byte> values)
    {
        // The order of values with the same count decides which one gets the shorter code. With few values
        // it comes from the way the sorting works.
        if (counts.Length <= 32)
        {
            KrakenCountSort.Sort(counts, values);
            return;
        }
        for (int i = 0; i < counts.Length; i++)
            counts[i] = counts[i] << 8 | values[i];
        counts.Sort();
        for (int i = 0; i < counts.Length; i++)
        {
            values[i] = (byte)counts[i];
            counts[i] >>= 8;
        }
    }

    /// <summary>
    /// Replaces rising counts with the lengths of the ideal codes, without a limit. This is the method of
    /// Moffat and Katajainen, which needs no other memory.
    /// </summary>
    private static void FindIdealLengths(Span<int> counts)
    {
        int n = counts.Length;
        counts[0] += counts[1];
        int root = 0, leaf = 2;
        for (int next = 1; next < n - 1; next++)
        {
            if (leaf < n && counts[leaf] <= counts[root])
            {
                counts[next] = counts[leaf++];
            }
            else
            {
                counts[next] = counts[root];
                counts[root++] = next;
            }
            if (leaf < n && (next <= root || counts[leaf] <= counts[root]))
            {
                counts[next] += counts[leaf++];
            }
            else
            {
                counts[next] += counts[root];
                counts[root++] = next;
            }
        }

        counts[n - 2] = 0;
        for (int i = n - 3; i >= 0; i--)
            counts[i] = counts[counts[i]] + 1;

        int depth = 0, node = n - 2;
        leaf = n - 1;
        for (int free = 1; free > 0; depth++)
        {
            int nodes = 0;
            for (; node >= 0 && counts[node] == depth; node--)
                nodes++;
            for (; free > nodes; free--)
                counts[leaf--] = depth;
            free = nodes * 2;
        }
    }

    /// <summary>
    /// Finds the best codes with at most 11 bits. For each bit there is a list with all values and pairs of
    /// entries of the list before, rising by their counts. A value gets one bit for each list that uses it.
    /// </summary>
    /// <param name="counts">Counts of the values, rising.</param>
    /// <param name="lengths">Gets the lengths.</param>
    private static void Limit(ReadOnlySpan<int> counts, Span<int> lengths)
    {
        int size = 2 * counts.Length - 2;
        Span<int> sums = stackalloc int[size], earlier = stackalloc int[size];
        Span<bool> isPair = stackalloc bool[MaxCodeLength * size];
        int used = 0;
        for (int list = 0; list < MaxCodeLength; list++)
        {
            Span<int> swap = earlier;
            earlier = sums;
            sums = swap;
            int value = 0, pair = 0, entries = used;
            for (used = 0; used < size; used++)
            {
                if (pair + 1 < entries && (value == counts.Length || earlier[pair] + earlier[pair + 1] <= counts[value]))
                {
                    sums[used] = earlier[pair] + earlier[pair + 1];
                    pair += 2;
                    isPair[list * size + used] = true;
                }
                else if (value < counts.Length)
                {
                    sums[used] = counts[value++];
                }
                else
                {
                    break;
                }
            }
        }

        lengths.Clear();
        for (int list = MaxCodeLength - 1; list >= 0; list--)
        {
            int pairs = isPair.Slice(list * size, used).Count(true);
            foreach (ref int length in lengths[..(used - pairs)])
                length++;
            used = pairs * 2;
        }
    }

    /// <summary>
    /// The quick way to keep all codes within the limit. Longer codes are cut, which takes too much of the
    /// code space. Then the codes that cost least for the space they free get one bit more. When too much
    /// space is free, the codes that win most get one bit less.
    /// </summary>
    /// <param name="counts">Counts of the values, rising.</param>
    /// <param name="lengths">Lengths of the codes, falling.</param>
    private static void LimitQuickly(ReadOnlySpan<int> counts, Span<int> lengths)
    {
        // first[l] is the rarest value with a code of l bits, end[l] the one behind the most frequent.
        Span<int> first = stackalloc int[MaxCodeLength + 2], end = stackalloc int[MaxCodeLength + 2];
        int excess = -(1 << MaxCodeLength);
        for (int l = MaxCodeLength, i = 0; l >= 1; l--)
        {
            first[l] = i;
            for (; i < lengths.Length && lengths[i] >= l; i++)
            {
                lengths[i] = l;
                excess += 1 << (MaxCodeLength - l);
            }
            end[l] = i;
        }

        // One bit more for a code of l bits frees 2^(10-l) places, one bit less needs 2^(11-l). So the counts
        // can be compared when they are shifted by l. A step may be larger than the excess, but not twice as
        // large.
        bool wasTooLarge = false;
        while (excess != 0)
        {
            int best = 0;
            if (excess > 0)
            {
                bool fits = false;
                for (int l = 1; l < MaxCodeLength; l++)
                {
                    if (first[l] == end[l])
                        continue;
                    bool fitsToo = 1 << (MaxCodeLength - 1 - l) < 2 * excess;
                    if (best == 0 || fitsToo && !fits || fitsToo == fits && (long)counts[first[l]] << l < (long)counts[first[best]] << best)
                        (best, fits) = (l, fitsToo);
                }
                // After a step that is too large, the steps back have to be small, or this would never end.
                wasTooLarge |= !fits;
                excess -= 1 << (MaxCodeLength - 1 - best);
                lengths[first[best]++]++;
                end[best + 1]++;
                continue;
            }

            for (int l = 2; l <= MaxCodeLength; l++)
            {
                int size = 1 << (MaxCodeLength - l);
                if (first[l] != end[l] && size < (wasTooLarge ? 1 - excess : -2 * excess)
                    && (best == 0 || (long)counts[end[l] - 1] << l > (long)counts[end[best] - 1] << best))
                    best = l;
            }
            excess += 1 << (MaxCodeLength - best);
            lengths[--end[best]]--;
            first[best - 1]--;
        }
    }
}
