using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using dnlib.DotNet;
using Newtonsoft.Json;

namespace Krypton.Runner
{
    internal static class NecrobitDumpRunner
    {
        public static int Run(string targetPath, string outputPath)
        {
            if (!File.Exists(targetPath))
            {
                Console.Error.WriteLine("[NecroBit] File not found: " + targetPath);
                return 1;
            }

            try
            {
                ExitGuard.Install();
                ExitGuard.Behavior = ExitGuardBehavior.Suppress;

                var assembly = LoadAndInitialize(targetPath);
                var hInstance = GetModuleBase(assembly);
                var methodsByRva = BuildMethodsByRva(targetPath);
                var rows = DumpHashtableBodies(assembly, hInstance, methodsByRva);
                AddBodiesWrittenInPlace(assembly, methodsByRva.Values, rows);
                AddShapes(assembly, rows);

                // The code of these methods has to be somewhere, so finding none isn't a result.
                var stubs = methodsByRva.Values.Count(m => m.StubSize > 0);
                if (rows.Count == 0 && stubs > 10 && stubs * 2 > methodsByRva.Count)
                {
                    Console.Error.WriteLine("[NecroBit] " + stubs + " of " + methodsByRva.Count +
                        " methods are empty in the file, but their code wasn't found in memory.");
                    return 3;
                }

                var result = new NecrobitDumpResult
                {
                    Assembly = Path.GetFullPath(targetPath),
                    CapturedAt = DateTime.UtcNow.ToString("o"),
                    RuntimeVersion = Environment.Version.ToString(),
                    HInstance = "0x" + hInstance.ToString("X", CultureInfo.InvariantCulture),
                    Methods = rows
                        .OrderBy(r => r.Token)
                        .ToList()
                };

                File.WriteAllText(
                    outputPath,
                    JsonConvert.SerializeObject(result, Formatting.Indented),
                    System.Text.Encoding.UTF8);

                Console.WriteLine("[NecroBit] Wrote " + result.Methods.Count + " method body row(s) to " + outputPath);
                foreach (var row in result.Methods.Take(20))
                {
                    Console.WriteLine(
                        "[NecroBit]   " + row.Token +
                        " rva=" + row.Rva +
                        " len=" + row.Length +
                        " source=" + row.SourceField);
                }

                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[NecroBit] Dump failed: " + ex);
                return 2;
            }
        }

        private static Assembly LoadAndInitialize(string targetPath)
        {
            var fullPath = Path.GetFullPath(targetPath);
            var baseDir = Path.GetDirectoryName(fullPath);
            AppDomain.CurrentDomain.AssemblyResolve += (s, e) =>
            {
                var name = new AssemblyName(e.Name).Name;
                var dll = Path.Combine(baseDir ?? string.Empty, name + ".dll");
                if (File.Exists(dll))
                    return Assembly.LoadFrom(dll);
                var exe = Path.Combine(baseDir ?? string.Empty, name + ".exe");
                return File.Exists(exe) ? Assembly.LoadFrom(exe) : null;
            };

            var assembly = Assembly.LoadFrom(fullPath);

            foreach (var module in assembly.Modules)
            {
                try { RuntimeHelpers.RunModuleConstructor(module.ModuleHandle); }
                catch { }
            }

            foreach (var type in GetAllTypesSafe(assembly))
            {
                if (type == null || type.ContainsGenericParameters)
                    continue;

                try { RuntimeHelpers.RunClassConstructor(type.TypeHandle); }
                catch { }
            }

            return assembly;
        }

        private static long GetModuleBase(Assembly assembly)
        {
            try
            {
                return Marshal.GetHINSTANCE(assembly.ManifestModule).ToInt64();
            }
            catch
            {
                return 0;
            }
        }

        private static Dictionary<uint, NecrobitMethodInfo> BuildMethodsByRva(string targetPath)
        {
            var result = new Dictionary<uint, NecrobitMethodInfo>();
            using (var module = ModuleDefMD.Load(targetPath, (ModuleContext)null))
            {
                foreach (var type in module.GetTypes())
                {
                    foreach (var method in type.Methods)
                    {
                        var rva = (uint)method.RVA;
                        if (rva == 0 || result.ContainsKey(rva))
                            continue;

                        result.Add(rva, new NecrobitMethodInfo
                        {
                            Token = method.MDToken.ToUInt32(),
                            FullName = method.FullName,
                            Rva = rva,
                            StubSize = GetStubSize(method)
                        });
                    }
                }
            }

            return result;
        }

        private static List<NecrobitMethodBodyEntry> DumpHashtableBodies(
            Assembly assembly,
            long hInstance,
            Dictionary<uint, NecrobitMethodInfo> methodsByRva)
        {
            var result = new List<NecrobitMethodBodyEntry>();
            var seenTokens = new HashSet<uint>();

            foreach (var type in GetAllTypesSafe(assembly))
            {
                if (type == null)
                    continue;

                foreach (var field in GetStaticFieldsSafe(type))
                {
                    IDictionary table;
                    try
                    {
                        // The field can be declared as object, so what counts is the value.
                        if (field.FieldType.IsValueType || field.FieldType == typeof(string))
                            continue;

                        table = field.GetValue(null) as IDictionary;
                    }
                    catch
                    {
                        continue;
                    }

                    if (table == null || table.Count == 0)
                        continue;

                    foreach (DictionaryEntry entry in table)
                    {
                        if (!TryConvertKey(entry.Key, out var key))
                            continue;

                        var body = ExtractByteArray(entry.Value);
                        if (body == null || body.Length == 0 || body.Length > 1024 * 1024)
                            continue;

                        foreach (var rva in GetRvaCandidates(key, hInstance))
                        {
                            if (!methodsByRva.TryGetValue(rva, out var method) ||
                                !seenTokens.Add(method.Token))
                            {
                                continue;
                            }

                            result.Add(new NecrobitMethodBodyEntry
                            {
                                Token = TokenText(method.Token),
                                Method = method.FullName,
                                Rva = "0x" + method.Rva.ToString("X8", CultureInfo.InvariantCulture),
                                EntryKey = "0x" + key.ToString("X", CultureInfo.InvariantCulture),
                                SourceField = SafeTypeName(type) + "::" + field.Name + "|" + SafeToken(field),
                                Length = body.Length,
                                Sha256 = Sha256(body),
                                Base64 = Convert.ToBase64String(body)
                            });
                            break;
                        }
                    }
                }
            }

            return result;
        }

        private static IEnumerable<uint> GetRvaCandidates(long key, long hInstance)
        {
            // The key is the address of the code, which follows a header of 1 byte (tiny) or
            // 12 bytes (fat: more than 8 stack slots, locals or exception handlers).
            var candidates = new[]
            {
                key - hInstance - 1,
                key - hInstance - 12,
                key - hInstance,
                key - 1,
                key - 12,
                key
            };

            var seen = new HashSet<uint>();
            foreach (var candidate in candidates)
            {
                if (candidate <= 0 || candidate > uint.MaxValue)
                    continue;

                var rva = (uint)candidate;
                if (seen.Add(rva))
                    yield return rva;
            }
        }

        // Some versions don't keep a table but write the code over the stub in memory.
        private static void AddBodiesWrittenInPlace(
            Assembly assembly, IEnumerable<NecrobitMethodInfo> methods, List<NecrobitMethodBodyEntry> rows)
        {
            var known = new HashSet<string>(rows.Select(r => r.Token));
            foreach (var method in methods)
            {
                if (method.StubSize == 0 || known.Contains(TokenText(method.Token)))
                    continue;

                var code = GetBody(assembly, method.Token)?.GetILAsByteArray();
                if (code == null || code.Length == 0 || code.Length == method.StubSize)
                    continue;

                rows.Add(new NecrobitMethodBodyEntry
                {
                    Token = TokenText(method.Token),
                    Method = method.FullName,
                    Rva = "0x" + method.Rva.ToString("X8", CultureInfo.InvariantCulture),
                    SourceField = "<memory>",
                    Length = code.Length,
                    Sha256 = Sha256(code),
                    Base64 = Convert.ToBase64String(code)
                });
            }
        }

        // The table has the code only. The locals and exception handlers are in the header,
        // which the protection corrects in memory, so the file doesn't have them either.
        private static void AddShapes(Assembly assembly, IEnumerable<NecrobitMethodBodyEntry> rows)
        {
            foreach (var row in rows)
            {
                var body = GetBody(assembly, uint.Parse(row.Token.Substring(2), NumberStyles.HexNumber));
                if (body == null)
                    continue;

                row.MaxStackSize = body.MaxStackSize;
                row.InitLocals = body.InitLocals;
                row.LocalSignatureToken = TokenText((uint)body.LocalSignatureMetadataToken);
                row.Eh = new List<NecrobitClause>();
                foreach (var clause in body.ExceptionHandlingClauses)
                {
                    var entry = new NecrobitClause
                    {
                        Flags = clause.Flags.ToString(),
                        TryOffset = clause.TryOffset,
                        TryLength = clause.TryLength,
                        HandlerOffset = clause.HandlerOffset,
                        HandlerLength = clause.HandlerLength
                    };
                    if (clause.Flags == ExceptionHandlingClauseOptions.Filter)
                        entry.FilterOffset = clause.FilterOffset;
                    if (clause.Flags == ExceptionHandlingClauseOptions.Clause)
                    {
                        try
                        {
                            entry.CatchTypeName = clause.CatchType.FullName;
                            entry.CatchTypeAssembly = clause.CatchType.Assembly.GetName().Name;
                        }
                        catch (Exception ex)
                        {
                            Console.Error.WriteLine("[NecroBit] " + row.Token + ": catch type unavailable: " + ex.Message);
                        }
                    }
                    row.Eh.Add(entry);
                }
            }
        }

        private static MethodBody GetBody(Assembly assembly, uint token)
        {
            try
            {
                return assembly.ManifestModule.ResolveMethod((int)token).GetMethodBody();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[NecroBit] " + TokenText(token) + ": body unavailable: " + ex.Message);
                return null;
            }
        }

        // A stub does nothing: nop or a constant, then ret. 0 if the method has real code.
        private static int GetStubSize(MethodDef method)
        {
            if (!method.HasBody || method.Body.Instructions.Count == 0 || method.Body.Instructions.Count > 6)
                return 0;
            var last = method.Body.Instructions.Count - 1;
            for (var i = 0; i < last; i++)
            {
                var name = method.Body.Instructions[i].OpCode.Name;
                if (name != "nop" && name != "ldnull" && !name.StartsWith("ldc.", StringComparison.Ordinal))
                    return 0;
            }
            return method.Body.Instructions[last].OpCode.Name == "ret"
                ? method.Body.Instructions.Sum(i => i.GetSize())
                : 0;
        }

        private static byte[] ExtractByteArray(object value)
        {
            if (value == null)
                return null;

            var direct = value as byte[];
            if (direct != null)
                return direct;

            var type = value.GetType();
            foreach (var field in type.GetFields(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance))
            {
                if (field.FieldType != typeof(byte[]))
                    continue;

                try
                {
                    return field.GetValue(value) as byte[];
                }
                catch
                {
                    return null;
                }
            }

            return null;
        }

        private static bool TryConvertKey(object key, out long value)
        {
            value = 0;
            if (key == null)
                return false;

            try
            {
                if (key is IntPtr ptr)
                {
                    value = ptr.ToInt64();
                    return true;
                }

                if (key is UIntPtr uptr)
                {
                    var raw = uptr.ToUInt64();
                    if (raw > long.MaxValue)
                        return false;
                    value = (long)raw;
                    return true;
                }

                if (key is ulong ulongValue)
                {
                    if (ulongValue > long.MaxValue)
                        return false;
                    value = (long)ulongValue;
                    return true;
                }

                if (key is IConvertible)
                {
                    value = Convert.ToInt64(key, CultureInfo.InvariantCulture);
                    return true;
                }
            }
            catch
            {
            }

            return false;
        }

        private static Type[] GetAllTypesSafe(Assembly assembly)
        {
            try
            {
                return assembly.GetTypes();
            }
            catch (ReflectionTypeLoadException ex)
            {
                return ex.Types.Where(t => t != null).ToArray();
            }
        }

        private static FieldInfo[] GetStaticFieldsSafe(Type type)
        {
            try
            {
                return type.GetFields(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static);
            }
            catch
            {
                return new FieldInfo[0];
            }
        }

        private static string Sha256(byte[] data)
        {
            using (var sha = SHA256.Create())
            {
                return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
            }
        }

        private static string SafeTypeName(Type type)
        {
            try
            {
                return type.FullName ?? type.Name;
            }
            catch
            {
                return "<type>";
            }
        }

        private static string SafeToken(MemberInfo member)
        {
            try
            {
                return TokenText((uint)member.MetadataToken);
            }
            catch
            {
                return "0x00000000";
            }
        }

        private static string TokenText(uint token)
        {
            return "0x" + token.ToString("X8", CultureInfo.InvariantCulture);
        }
    }

    internal sealed class NecrobitDumpResult
    {
        public string Assembly { get; set; }
        public string CapturedAt { get; set; }
        public string RuntimeVersion { get; set; }
        public string HInstance { get; set; }
        public List<NecrobitMethodBodyEntry> Methods { get; set; }
    }

    internal sealed class NecrobitMethodBodyEntry
    {
        public string Token { get; set; }
        public string Method { get; set; }
        public string Rva { get; set; }
        public string EntryKey { get; set; }
        public string SourceField { get; set; }
        public int Length { get; set; }
        public string Sha256 { get; set; }
        public string Base64 { get; set; }
        public int MaxStackSize { get; set; }
        public bool InitLocals { get; set; }
        [JsonProperty(NullValueHandling = NullValueHandling.Ignore)]
        public string LocalSignatureToken { get; set; }
        [JsonProperty(NullValueHandling = NullValueHandling.Ignore)]
        public List<NecrobitClause> Eh { get; set; }
    }

    internal sealed class NecrobitClause
    {
        public string Flags { get; set; }
        public int TryOffset { get; set; }
        public int TryLength { get; set; }
        public int HandlerOffset { get; set; }
        public int HandlerLength { get; set; }
        public int FilterOffset { get; set; }
        public string CatchTypeName { get; set; }
        public string CatchTypeAssembly { get; set; }
    }

    internal sealed class NecrobitMethodInfo
    {
        public uint Token { get; set; }
        public string FullName { get; set; }
        public uint Rva { get; set; }
        public int StubSize { get; set; }
    }
}
