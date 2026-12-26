using System;
using System.IO;
using System.Security.Cryptography;

namespace Krypton.Core
{
    public class DevirtualizationOptions
    {
        private readonly string _capturePrefix;

        public DevirtualizationOptions(string path, ILogger logger, string outputDirectory = null)
        {
            if (logger == null)
                throw new ArgumentNullException(nameof(logger));
            if (string.IsNullOrWhiteSpace(path))
                throw new ArgumentException("Input assembly path cannot be empty.", nameof(path));

            var fullPath = Path.GetFullPath(path);
            if (!File.Exists(fullPath))
                throw new FileNotFoundException("Input assembly file was not found.", fullPath);

            var directory = Path.GetDirectoryName(fullPath)!;
            if (!string.IsNullOrWhiteSpace(outputDirectory))
            {
                directory = Path.GetFullPath(outputDirectory);
                Directory.CreateDirectory(directory);
            }

            FilePath = fullPath;
            Logger = logger;
            InputSha256 = ComputeSha256(fullPath);

            var name = Path.GetFileNameWithoutExtension(fullPath);
            OutPath = Path.Combine(directory, name + "-Devirtualized" + Path.GetExtension(fullPath));
            _capturePrefix = Path.Combine(directory, name + "-" + InputSha256.Substring(0, 12));
        }

        public string FilePath { get; set; }
        public ILogger Logger { get; set; }
        public string OutPath { get; set; }
        public string InputSha256 { get; }
        public bool StrictDiagnostics { get; set; }

        // False: the target is only read. True: Krypton.Runner loads it and runs its code
        // with the rights of the current user, so it's off unless the user asks for it.
        public bool AllowExecution { get; set; } = string.Equals(
            Environment.GetEnvironmentVariable("KRYPTON_ALLOW_EXECUTION"), "1", StringComparison.Ordinal);

        // Path of a file with data that was captured from the input. Later runs read these
        // files, so the name has the input's hash: another file with the same name can't get
        // its data.
        public string GetCapturePath(string suffix) => _capturePrefix + "-" + suffix;

        private static string ComputeSha256(string path)
        {
            using var stream = File.OpenRead(path);
            using var sha256 = SHA256.Create();
            return BitConverter.ToString(sha256.ComputeHash(stream)).Replace("-", string.Empty).ToLowerInvariant();
        }
    }
}
