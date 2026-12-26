using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace Krypton.Pipeline
{
    // Starts a process with a time limit and, in Windows, a memory limit. When it returns,
    // the process and the processes it started are dead. This keeps a target from hanging
    // the analysis. It is NOT a sandbox: the process can still use files and the network.
    internal static class LimitedProcess
    {
        private const int MaxOutputLength = 1_000_000;
        private const ulong MemoryLimit = 2UL * 1024 * 1024 * 1024;

        internal sealed class Result
        {
            public int? ExitCode { get; set; } // null if it was killed
            public bool TimedOut => ExitCode == null;
            public string Output { get; set; }
            public string Error { get; set; }
        }

        public static Result Run(string fileName, IEnumerable<string> arguments, TimeSpan timeout)
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = fileName,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            foreach (var argument in arguments)
                startInfo.ArgumentList.Add(argument);

            var output = new StringBuilder();
            var error = new StringBuilder();
            using var job = JobObject.Create(MemoryLimit);
            using var process = new Process { StartInfo = startInfo };
            // Both pipes are read all the time: if one is full, the process waits forever
            process.OutputDataReceived += (sender, e) => Append(output, e.Data);
            process.ErrorDataReceived += (sender, e) => Append(error, e.Data);

            process.Start();
            int? exitCode = null;
            try
            {
                job?.Assign(process);
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                if (process.WaitForExit((int)timeout.TotalMilliseconds))
                    exitCode = process.ExitCode;
            }
            finally
            {
                if (exitCode == null)
                {
                    try { process.Kill(entireProcessTree: true); }
                    catch (Exception ex) when (ex is InvalidOperationException || ex is Win32Exception || ex is AggregateException) { }
                }
                // Also ends what the process left behind
                job?.Terminate();
            }

            // Waits for the rest of the output. If something still has the pipe open, don't wait for it.
            Task.Run(() =>
            {
                try { process.WaitForExit(); }
                catch (Exception ex) when (ex is InvalidOperationException || ex is Win32Exception) { }
            }).Wait(TimeSpan.FromSeconds(5));

            lock (output)
            lock (error)
                return new Result { ExitCode = exitCode, Output = output.ToString(), Error = error.ToString() };
        }

        private static void Append(StringBuilder builder, string line)
        {
            if (line == null)
                return;
            lock (builder)
            {
                if (builder.Length < MaxOutputLength)
                    builder.Append(line, 0, Math.Min(line.Length, MaxOutputLength - builder.Length)).Append('\n');
            }
        }

        // https://learn.microsoft.com/windows/win32/procthread/job-objects
        private sealed class JobObject : IDisposable
        {
            private const int ExtendedLimitInformation = 9;
            private const uint LimitDieOnUnhandledException = 0x400;
            private const uint LimitJobMemory = 0x200;
            private const uint LimitKillOnJobClose = 0x2000;

            private IntPtr _handle;

            private JobObject(IntPtr handle) => _handle = handle;

            public static JobObject Create(ulong memoryLimit)
            {
                if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                    return null;

                var handle = CreateJobObject(IntPtr.Zero, null);
                if (handle == IntPtr.Zero)
                    throw new Win32Exception();
                var job = new JobObject(handle);

                var limits = new ExtendedLimits();
                limits.Basic.LimitFlags = LimitDieOnUnhandledException | LimitJobMemory | LimitKillOnJobClose;
                limits.JobMemoryLimit = (UIntPtr)memoryLimit;
                if (!SetInformationJobObject(handle, ExtendedLimitInformation, ref limits, Marshal.SizeOf<ExtendedLimits>()))
                {
                    var exception = new Win32Exception();
                    job.Dispose();
                    throw exception;
                }

                return job;
            }

            public void Assign(Process process)
            {
                if (!AssignProcessToJobObject(_handle, process.Handle) && !process.HasExited)
                    throw new Win32Exception();
            }

            public void Terminate() => TerminateJobObject(_handle, 1);

            public void Dispose()
            {
                CloseHandle(_handle);
                _handle = IntPtr.Zero;
            }

            [StructLayout(LayoutKind.Sequential)]
            private struct BasicLimits
            {
                public long PerProcessUserTimeLimit;
                public long PerJobUserTimeLimit;
                public uint LimitFlags;
                public UIntPtr MinimumWorkingSetSize;
                public UIntPtr MaximumWorkingSetSize;
                public uint ActiveProcessLimit;
                public UIntPtr Affinity;
                public uint PriorityClass;
                public uint SchedulingClass;
            }

            [StructLayout(LayoutKind.Sequential)]
            private struct ExtendedLimits
            {
                public BasicLimits Basic;
                public ulong ReadOperationCount;
                public ulong WriteOperationCount;
                public ulong OtherOperationCount;
                public ulong ReadTransferCount;
                public ulong WriteTransferCount;
                public ulong OtherTransferCount;
                public UIntPtr ProcessMemoryLimit;
                public UIntPtr JobMemoryLimit;
                public UIntPtr PeakProcessMemoryUsed;
                public UIntPtr PeakJobMemoryUsed;
            }

            [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
            private static extern IntPtr CreateJobObject(IntPtr attributes, string name);

            [DllImport("kernel32", SetLastError = true)]
            private static extern bool SetInformationJobObject(IntPtr job, int infoClass, ref ExtendedLimits info, int length);

            [DllImport("kernel32", SetLastError = true)]
            private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

            [DllImport("kernel32", SetLastError = true)]
            private static extern bool TerminateJobObject(IntPtr job, uint exitCode);

            [DllImport("kernel32", SetLastError = true)]
            private static extern bool CloseHandle(IntPtr handle);
        }
    }
}
