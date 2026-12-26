using System;
using System.Linq;
using Krypton.Core;

namespace Krypton.Pipeline.Services
{
    internal static class OutputEligibilityService
    {
        internal sealed class OutputDecision
        {
            public bool ShouldWriteOutput { get; set; }
            public bool RemoveStaleOutput { get; set; }
            public string SkipReason { get; set; }
            public int MethodsWithUnknownCount { get; set; }
            public bool AllowStabilizationOnly { get; set; }
        }

        public static OutputDecision Evaluate(DevirtualizationCtx ctx)
        {
            var decision = new OutputDecision();
            if (ctx == null)
                return decision;

            decision.AllowStabilizationOnly = string.Equals(
                Environment.GetEnvironmentVariable("KRYPTON_ALLOW_STABILIZATION_ONLY_OUTPUT"),
                "1",
                StringComparison.Ordinal);

            // Without a solved VM method there can still be recovered calls, strings, names or
            // NecroBit bodies. Whether anything really changed is checked again when writing.
            var hasOtherChanges = ctx.RecoveredItemCount > 0 || ctx.CleanedItemCount > 0 || ctx.Options.AllowExecution;
            if (ctx.ReplacedMethodCount <= 0 && !hasOtherChanges)
            {
                if (!decision.AllowStabilizationOnly)
                {
                    decision.ShouldWriteOutput = false;
                    decision.RemoveStaleOutput = true;
                    decision.SkipReason =
                        "No methods were replaced. Skipping output write to avoid producing a misleading copy of the original input.";
                    return decision;
                }
            }

            var methodsWithUnknown = ctx.VirtualizedMethods
                .Where(q => q.DecodeError != null || q.MethodBody.Instructions.Any(i => !i.IsResolved))
                .ToList();
            decision.MethodsWithUnknownCount = methodsWithUnknown.Count;
            // The report says which methods aren't solved, and those keep the body they had.
            var allowPartialOutput = !string.Equals(
                Environment.GetEnvironmentVariable("KRYPTON_ALLOW_PARTIAL_OUTPUT"),
                "0",
                StringComparison.Ordinal);
            if (methodsWithUnknown.Count > 0 && !allowPartialOutput)
            {
                decision.ShouldWriteOutput = false;
                decision.RemoveStaleOutput = true;
                decision.SkipReason =
                    "Unresolved VM opcodes remain and KRYPTON_ALLOW_PARTIAL_OUTPUT=0 forbids partial output.";
                return decision;
            }

            var hasRecompiledBodies = ctx.VirtualizedMethods.Any(q => q.RecompiledBody != null);
            if (!hasRecompiledBodies && !hasOtherChanges && !decision.AllowStabilizationOnly)
            {
                decision.ShouldWriteOutput = false;
                decision.RemoveStaleOutput = true;
                decision.SkipReason = "No method was fully recompiled and replaced. Skipping assembly write.";
                return decision;
            }

            decision.ShouldWriteOutput = true;
            return decision;
        }
    }
}
