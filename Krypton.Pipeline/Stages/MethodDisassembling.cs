using System;
using System.Collections.Generic;
using System.Linq;
using AsmResolver.DotNet;
using Krypton.Core;
using Krypton.Core.Architecture;
using Krypton.Core.Disassembly;
using Krypton.Core.Payload;

namespace Krypton.Pipeline.Stages
{
    public class MethodDisassembling : IStage
    {
        public string Name => nameof(MethodDisassembling);

        public void Run(DevirtualizationCtx Ctx)
        {
            Ctx.VirtualizedMethods = new List<VMMethod>();
            var decoder = Ctx.InstructionDecoder ?? new VmInstructionDecoder();
            var methodLayouts = Ctx.GetMethodLayouts();
            for (var i = 0; i < methodLayouts.Count; i++)
            {
                var method = Disassemble(Ctx, decoder, methodLayouts[i]);
                Ctx.VirtualizedMethods.Add(method);

                var instructions = method.MethodBody.Instructions;
                var total = instructions.Count;
                var mapped = instructions.Count(q => q.IsResolved);
                var unknown = total - mapped;
                var parent = method.Parent?.FullName ?? "<unresolved method>";
                Ctx.Options.Logger.Info(
                    $"Method {i + 1}/{methodLayouts.Count}: {parent} | total={total}, mapped={mapped}, unknown={unknown}");

                if (unknown > 0)
                {
                    var topUnknownBytes = instructions
                        .Where(q => !q.IsResolved)
                        .GroupBy(q => q.VmByte)
                        .OrderByDescending(q => q.Count())
                        .Take(12)
                        .Select(q => $"0x{q.Key:X2}={q.Count()}")
                        .ToArray();
                    Ctx.Options.Logger.Warning(
                        $"Unknown VM byte kinds in {parent}: {string.Join(", ", topUnknownBytes)}");
                }

                if (IsEnvironmentEnabled("KRYPTON_LOG_VM_BYTE_HISTOGRAM"))
                {
                    var histogram = instructions
                        .GroupBy(q => q.VmByte)
                        .OrderByDescending(q => q.Count())
                        .Take(16)
                        .Select(q => $"0x{q.Key:X2}={q.Count()}")
                        .ToArray();
                    Ctx.Options.Logger.Info(
                        $"VM byte histogram for {parent}: {string.Join(", ", histogram)}");
                }
            }
        }

        // One damaged record must not cost the other methods their analysis.
        private static VMMethod Disassemble(
            DevirtualizationCtx ctx, IInstructionDecoder decoder, VmMethodLayout layout)
        {
            string error;
            try
            {
                var method = decoder.DisassembleMethod(ctx, layout.MethodKey);
                var position = ctx.Parser.Reader.BaseStream.Position;
                if (layout.Size <= 0 || position == layout.EndOffset)
                    return method;
                error = $"decoding ended at {position}, but the record ends at {layout.EndOffset}";
            }
            catch (Exception ex)
            {
                error = ex.Message;
            }

            var failed = new VMMethod(layout.MethodKey) { DecodeError = error };
            try
            {
                ctx.Parser.Reader.BaseStream.Position = layout.MethodKey;
                if (ctx.Module.TryLookupMember(ctx.Parser.ReadEncryptedByte(), out var member))
                    failed.Parent = member as MethodDefinition;
            }
            catch (Exception)
            {
                // The name is only for the report.
            }

            ctx.Options.Logger.Error(
                $"VM method at key {layout.MethodKey} ({failed.Parent?.FullName ?? "<unresolved method>"}) " +
                $"could not be decoded and is left as is: {error}");
            return failed;
        }

        private bool IsEnvironmentEnabled(string variableName)
        {
            var raw = Environment.GetEnvironmentVariable(variableName);
            if (string.IsNullOrWhiteSpace(raw))
                return false;
            return string.Equals(raw, "1", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(raw, "true", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(raw, "yes", StringComparison.OrdinalIgnoreCase);
        }
    }
}
