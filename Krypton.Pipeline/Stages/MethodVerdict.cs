using System;
using System.Collections.Generic;
using System.Linq;
using AsmResolver.DotNet;
using AsmResolver.PE.DotNet.Cil;
using Krypton.Core;
using Krypton.Core.Architecture;

namespace Krypton.Pipeline.Stages
{
    // Decides per method whether the rebuilt code can be trusted, so one method that isn't
    // solved doesn't cost the others their output, and doesn't look solved either.
    internal static class MethodVerdict
    {
        // From here on the evidence names the opcode itself. Below it, the opcode was the best
        // of several candidates, so the others have to be ruled out before it counts as solved.
        private const double CertainConfidence = 0.95;
        private const int MaxComparedInstructions = 512;

        public static void Decide(DevirtualizationCtx ctx, VMMethod method)
        {
            method.StatusReason = FindProblem(ctx, method);
            if (method.StatusReason != null)
            {
                method.Status = VMMethodStatus.Unsolved;
                return;
            }

            var guesses = method.MethodBody.Instructions.Select(i => i.VmByte).Distinct()
                .Where(ctx.OpcodeAlternatives.ContainsKey).OrderBy(b => b)
                .Select(b => $"vm 0x{b:X2} = {ctx.PatternMatcher.GetOpCodeValue(b)}, also possible: " +
                             string.Join(", ", ctx.OpcodeAlternatives[b].Take(6)) +
                             (ctx.OpcodeAlternatives[b].Count > 6 ? ", ..." : string.Empty))
                .ToList();
            method.Status = guesses.Count > 0 ? VMMethodStatus.Guessed : VMMethodStatus.Solved;
            method.StatusReason = guesses.Count > 0 ? string.Join("; ", guesses) : null;
        }

        private static string FindProblem(DevirtualizationCtx ctx, VMMethod method)
        {
            if (method.DecodeError != null)
                return "its record could not be decoded: " + method.DecodeError;
            var unknown = method.MethodBody.Instructions.Count(i => !i.IsResolved);
            if (unknown > 0)
                return $"{unknown} instruction(s) are unknown";
            if (method.RecompiledBody == null)
                return "it could not be rebuilt";

            var mapping = Mapping(method);
            if (!GlobalStackConstraintSolver.IsStackConsistent(ctx, method, mapping, true, out var reason, out var index) ||
                !TypedStackConstraint.IsTypeConsistent(ctx, method, mapping, out reason, out index))
            {
                return $"instruction {index}: {reason}";
            }

            if (method.CilIssueCount > 0 || method.DnlibIssueCount > 0)
                return $"the rebuilt IL has stack problems (cil={method.CilIssueCount}, dnlib={method.DnlibIssueCount})";
            return null;
        }

        private static Dictionary<int, VMOpCode> Mapping(VMMethod method)
        {
            var mapping = new Dictionary<int, VMOpCode>();
            foreach (var instruction in method.MethodBody.Instructions)
                mapping[instruction.VmByte] = instruction.OpCode;
            return mapping;
        }

        // For each byte without certain evidence: which other opcodes keep every method valid
        // that is valid now? Methods that are wrong anyway can't tell anything about it.
        public static void FindAlternatives(DevirtualizationCtx ctx)
        {
            ctx.OpcodeAlternatives.Clear();
            if (ctx.OpcodeConfidence == null)
                return;

            bool IsValid(VMMethod method, IReadOnlyDictionary<int, VMOpCode> mapping) =>
                GlobalStackConstraintSolver.IsStackConsistent(
                    ctx, method, mapping, true, out _, out _, requireFullReachability: true) &&
                TypedStackConstraint.IsTypeConsistent(ctx, method, mapping, out _, out _);

            var valid = ctx.VirtualizedMethods
                .Where(m => m.DecodeError == null && m.MethodBody.Instructions.Count > 0 &&
                            m.MethodBody.Instructions.Count <= MaxComparedInstructions &&
                            m.MethodBody.Instructions.All(i => i.IsResolved))
                .Select(m => (Method: m, Mapping: Mapping(m)))
                .Where(m => IsValid(m.Method, m.Mapping))
                .ToList();

            foreach (var vmByte in valid.SelectMany(m => m.Mapping.Keys).Distinct().OrderBy(b => b).ToList())
            {
                if (ctx.OpcodeConfidence.TryGetValue(vmByte, out var confidence) &&
                    confidence.Confidence >= CertainConfidence ||
                    !ctx.TryGetOperandType(vmByte, out var operandType))
                {
                    continue;
                }

                var methods = valid.Where(m => m.Mapping.ContainsKey(vmByte)).ToList();
                var current = methods[0].Mapping[vmByte];
                var alternatives = VMOpCodeCatalog.GetCandidates(operandType)
                    .Where(op => op != current && !IsSameForTheResult(op, current))
                    .Where(op => methods.All(m =>
                    {
                        if (!GlobalStackConstraintSolver.IsUsableInMethod(ctx, m.Method, vmByte, op))
                            return false;
                        m.Mapping[vmByte] = op;
                        var fits = IsValid(m.Method, m.Mapping);
                        m.Mapping[vmByte] = current;
                        return fits;
                    }))
                    .ToList();
                if (alternatives.Count > 0)
                    ctx.OpcodeAlternatives[vmByte] = alternatives;
            }
        }

        private static bool IsSameForTheResult(VMOpCode left, VMOpCode right)
        {
            // The lowering writes call or callvirt depending on the method that is called.
            return IsCall(left) && IsCall(right);
        }

        private static bool IsCall(VMOpCode opCode) => opCode == VMOpCode.Call || opCode == VMOpCode.Callvirt;

        // A protected method that works on its own calls into the VM. If NecroBit took its body
        // out as well, there is only a stub that returns, and keeping that would lose the method.
        public static bool HasUsableBody(MethodDefinition method)
        {
            return method?.CilMethodBody != null &&
                   method.CilMethodBody.Instructions.Any(i =>
                       i.OpCode.FlowControl == CilFlowControl.Call);
        }
    }
}
