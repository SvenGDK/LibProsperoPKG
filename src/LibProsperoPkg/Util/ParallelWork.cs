// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Runs work on several threads.
#nullable enable
using System;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

namespace LibProsperoPkg.Util;

/// <summary>Runs work on several threads.</summary>
internal static class ParallelWork
{
    /// <summary>
    /// Calls <paramref name="work"/> for every number from 0 to <paramref name="count"/> - 1. The first error is
    /// thrown as it is, not inside of an <see cref="AggregateException"/>.
    /// </summary>
    /// <exception cref="OperationCanceledException">The work was stopped with <paramref name="cancellationToken"/>.</exception>
    public static void Run(int count, int threads, Action<int> work, CancellationToken cancellationToken = default)
    {
        try { Parallel.For(0, count, new ParallelOptions { MaxDegreeOfParallelism = threads, CancellationToken = cancellationToken }, work); }
        catch (AggregateException ex) when (ex.InnerException is not null)
        {
            ExceptionDispatchInfo.Throw(ex.InnerException);
        }
    }
}
