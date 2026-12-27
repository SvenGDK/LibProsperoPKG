// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Sorts up to 32 byte values by their counts. Values with the same count end up in the order that this way
// of sorting gives them. The packing tool has the same order, and it decides which value gets the shorter
// code. That is why the sorting of .NET is not used here.
#nullable enable
using System;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Sorts byte values by their counts, see the file header.</summary>
internal readonly ref struct KrakenCountSort
{
    private readonly Span<int> _counts;
    private readonly Span<byte> _values;

    private KrakenCountSort(Span<int> counts, Span<byte> values)
    {
        _counts = counts;
        _values = values;
    }

    /// <summary>Sorts the counts, the lowest first, and the values with them.</summary>
    public static void Sort(Span<int> counts, Span<byte> values)
    {
        int most = 0;
        for (int size = counts.Length; size > 0; size = (size >> 1) + (size >> 2))
            most++;
        new KrakenCountSort(counts, values).Sort(stackalloc (int, int)[most]);
    }

    /// <param name="waiting">
    /// Room for parts that wait. A part is sorted with a heap when there is no room left.
    /// </param>
    private void Sort(Span<(int First, int Last)> waiting)
    {
        int first = 0, last = _counts.Length - 1, parts = 0;
        while (true)
        {
            int size = last - first + 1;
            if (size > 4 && parts < waiting.Length)
            {
                SortThree(first, first + (size >> 1), last);
                (int left, int right) = Divide(first, first + (size >> 1), last);

                // The smaller part waits.
                bool isLeftLarger = last - right < left - first;
                waiting[parts++] = isLeftLarger ? (right, last) : (first, left);
                (first, last) = isLeftLarger ? (first, left) : (right, last);
                continue;
            }

            if (size > 4)
            {
                SortThree(first, first + (size >> 1), last);
                SortWithHeap(first, size);
            }
            else if (size > 2)
            {
                SortThree(first, first + (size >> 1), last);
                if (size == 4)
                    InsertSecond(first, last);
            }
            else if (size == 2 && _counts[last] < _counts[first])
            {
                Swap(first, last);
            }

            if (parts == 0)
                return;
            (first, last) = waiting[--parts];
        }
    }

    private void Swap(int a, int b)
    {
        (_counts[a], _counts[b]) = (_counts[b], _counts[a]);
        (_values[a], _values[b]) = (_values[b], _values[a]);
    }

    /// <summary>Sorts three entries.</summary>
    private void SortThree(int a, int b, int c)
    {
        if (_counts[b] < _counts[a])
        {
            if (_counts[b] >= _counts[c])
            {
                Swap(a, c);
                return;
            }
            Swap(a, b);
            if (_counts[b] >= _counts[c])
                Swap(b, c);
        }
        else if (_counts[c] < _counts[b])
        {
            Swap(b, c);
            if (_counts[b] <= _counts[a])
                Swap(a, b);
        }
    }

    /// <summary>Sorts the second one of four entries when the others are sorted.</summary>
    private void InsertSecond(int first, int last)
    {
        int second = first + 1, third = first + 2;
        if (_counts[third] < _counts[second])
        {
            Swap(second, third);
            if (_counts[third] >= _counts[last])
                Swap(third, last);
        }
        else if (_counts[second] < _counts[first])
        {
            Swap(first, second);
        }
    }

    /// <summary>
    /// Moves the entries below the middle one to the left and the ones above it to the right. Entries with
    /// the same count next to it are ready.
    /// </summary>
    /// <returns>The end of the left part and the start of the right part.</returns>
    private (int Left, int Right) Divide(int first, int middle, int last)
    {
        Swap(first, middle);
        int left = first, right = last;
        while (true)
        {
            do
                right--;
            while (_counts[first] < _counts[right]);
            if (right <= left)
                break;
            do
                left++;
            while (_counts[left] < _counts[first]);
            if (right <= left)
            {
                left--;
                break;
            }
            Swap(left, right);
        }
        Swap(first, left);

        int count = _counts[left];
        right = left;
        do
            right++;
        while (right < last && _counts[right] <= count);
        do
            left--;
        while (left > first && _counts[left] >= count);
        return (left, right);
    }

    private void SortWithHeap(int start, int size)
    {
        for (int i = size / 2 - 1; i >= 0; i--)
            SiftDown(start, i, size);
        for (int end = size - 1; end > 0; end--)
        {
            Swap(start, start + end);
            SiftDown(start, 0, end);
        }
    }

    private void SiftDown(int start, int i, int size)
    {
        for (int child = 2 * i + 1; child < size; child = 2 * i + 1)
        {
            if (child + 1 < size && _counts[start + child] < _counts[start + child + 1])
                child++;
            if (_counts[start + i] >= _counts[start + child])
                return;
            Swap(start + i, start + child);
            i = child;
        }
    }
}
