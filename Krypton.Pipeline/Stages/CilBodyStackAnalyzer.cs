using System;
using System.Collections.Generic;
using System.Linq;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Signatures;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.PE.DotNet.Cil;
using Krypton.Core;
using Krypton.Core.Architecture;

namespace Krypton.Pipeline.Stages
{
    internal static class CilBodyStackAnalyzer
    {
        private const int MaxStatesPerInstruction = 24;
        private const int MaxTrackedStackDepth = 128;

        public static CilBodyAnalysisResult Analyze(
            DevirtualizationCtx ctx,
            VMMethod vmMethod,
            RecompiledMethodArtifact artifact)
        {
            if (artifact?.Body?.Instructions == null || artifact.Body.Instructions.Count == 0)
                return new CilBodyAnalysisResult();

            var body = artifact.Body;
            var instructions = body.Instructions;
            // Dispatcher specialization can emit multiple structurally identical
            // instruction clones. Branch labels identify a specific clone, so the
            // index must use reference identity rather than value equality.
            var instructionIndexByInstruction = new Dictionary<CilInstruction, int>(
                instructions.Count,
                ReferenceEqualityComparer.Instance);
            for (var i = 0; i < instructions.Count; i++)
                instructionIndexByInstruction[instructions[i]] = i;

            var result = new CilBodyAnalysisResult();
            var worklist = new BoundedStateWorklist(instructions.Count, MaxStatesPerInstruction);
            worklist.TryEnqueue(0, 0);

            // A catch handler is also a control-flow entry point. The CLR places the
            // caught exception on its evaluation stack, whereas finally/fault handlers
            // start empty. This exposes a missing Pop/Stloc at a handler entry.
            foreach (var handler in body.ExceptionHandlers)
            {
                if (handler?.HandlerStart == null ||
                    !TryGetTargetIndex(handler.HandlerStart, instructionIndexByInstruction, out var handlerStart))
                {
                    continue;
                }

                // Filter code and the handler it guards both start with the exception too.
                var isFilter = handler.HandlerType == CilExceptionHandlerType.Filter;
                var handlerDepth = isFilter || handler.HandlerType == CilExceptionHandlerType.Exception ? 1 : 0;
                worklist.TryEnqueue(handlerStart, handlerDepth);
                if (isFilter &&
                    TryGetTargetIndex(handler.FilterStart, instructionIndexByInstruction, out var filterStart))
                {
                    worklist.TryEnqueue(filterStart, 1);
                }
            }

            while (worklist.TryDequeue(out var index, out var depth))
            {
                var instruction = instructions[index];
                if (!TryGetStackEffect(vmMethod, body, instruction, out var pop, out var push))
                {
                    // Stopping quietly here would hide every later error on this path and
                    // make a wrong opcode look better than the right one.
                    RegisterIssue(result, artifact.InstructionOrigins, index, $"unknown stack effect at il-index {index}: op={instruction.OpCode.Code}");
                    continue;
                }

                var effectiveDepth = depth;
                if (effectiveDepth < pop)
                {
                    RegisterIssue(result, artifact.InstructionOrigins, index, $"stack underflow at il-index {index}: depth={effectiveDepth}, pop={pop}, op={instruction.OpCode.Code}");
                    effectiveDepth = pop;
                }

                var nextDepth = effectiveDepth - pop + push;
                if (nextDepth < 0)
                {
                    RegisterIssue(result, artifact.InstructionOrigins, index, $"negative stack depth at il-index {index}: {nextDepth}");
                    nextDepth = 0;
                }
                if (nextDepth > MaxTrackedStackDepth)
                {
                    RegisterIssue(result, artifact.InstructionOrigins, index, $"stack depth exceeded tracking limit at il-index {index}: {nextDepth}");
                    nextDepth = MaxTrackedStackDepth;
                }

                if (nextDepth > result.MaxObservedDepth)
                    result.MaxObservedDepth = nextDepth;

                var code = instruction.OpCode.Code;
                switch (code)
                {
                    case CilCode.Br:
                    case CilCode.Br_S:
                    {
                        if (!TryGetTargetIndex(instruction.Operand, instructionIndexByInstruction, out var target))
                        {
                            RegisterIssue(result, artifact.InstructionOrigins, index, $"invalid branch target at il-index {index}");
                            break;
                        }

                        QueueSuccessor(worklist, artifact, result, index, target, nextDepth);
                        break;
                    }
                    case CilCode.Leave:
                    case CilCode.Leave_S:
                    {
                        if (!TryGetTargetIndex(instruction.Operand, instructionIndexByInstruction, out var target))
                        {
                            RegisterIssue(result, artifact.InstructionOrigins, index, $"invalid leave target at il-index {index}");
                            break;
                        }

                        if (nextDepth != 0)
                        {
                            RegisterIssue(
                                result,
                                artifact.InstructionOrigins,
                                index,
                                $"non-empty stack at leave il-index {index}: depth={nextDepth}");
                        }

                        QueueSuccessor(worklist, artifact, result, index, target, 0);
                        break;
                    }
                    case var _ when code != CilCode.Switch &&
                                    instruction.OpCode.FlowControl == CilFlowControl.ConditionalBranch:
                    {
                        if (!TryGetTargetIndex(instruction.Operand, instructionIndexByInstruction, out var target))
                        {
                            RegisterIssue(result, artifact.InstructionOrigins, index, $"invalid conditional target at il-index {index}");
                            break;
                        }

                        QueueSuccessor(worklist, artifact, result, index, target, nextDepth);
                        EnqueueFallThrough(worklist, artifact, result, index, nextDepth, instructions.Count);
                        break;
                    }
                    case CilCode.Switch:
                    {
                        if (!(instruction.Operand is IList<ICilLabel> labels) || labels.Count == 0)
                        {
                            RegisterIssue(result, artifact.InstructionOrigins, index, $"invalid switch labels at il-index {index}");
                            break;
                        }

                        foreach (var label in labels)
                        {
                            if (!TryGetTargetIndex(label, instructionIndexByInstruction, out var target))
                            {
                                RegisterIssue(result, artifact.InstructionOrigins, index, $"invalid switch target at il-index {index}");
                                continue;
                            }

                            QueueSuccessor(worklist, artifact, result, index, target, nextDepth);
                        }

                        EnqueueFallThrough(worklist, artifact, result, index, nextDepth, instructions.Count);
                        break;
                    }
                    case CilCode.Ret:
                        if (depth != pop)
                        {
                            RegisterIssue(
                                result,
                                artifact.InstructionOrigins,
                                index,
                                $"invalid stack depth at ret il-index {index}: depth={depth}, expected={pop}");
                        }
                        break;
                    case CilCode.Endfinally:
                    case CilCode.Endfilter:
                    case CilCode.Throw:
                    case CilCode.Rethrow:
                    case CilCode.Jmp:
                        break;
                    default:
                        EnqueueFallThrough(worklist, artifact, result, index, nextDepth, instructions.Count);
                        break;
                }
            }

            if (string.Equals(
                    Environment.GetEnvironmentVariable("KRYPTON_LOG_CIL_STACK"),
                    "1",
                    StringComparison.Ordinal) &&
                result.TotalIssues > 0)
            {
                var methodName = vmMethod?.Parent?.FullName ?? "<unknown>";
                ctx?.Options?.Logger?.Warning(
                    $"CIL stack analysis found {result.TotalIssues} issue(s) in {methodName}. Top vm bytes: {string.Join(", ", result.IssuesByVmByte.OrderByDescending(q => q.Value).Take(6).Select(q => $"0x{q.Key:X2}={q.Value}"))}");
                if (result.Messages.Count > 0)
                {
                    ctx?.Options?.Logger?.Info(
                        $"CIL stack samples for {methodName}: {string.Join(" | ", result.Messages.Take(6))}");
                }
            }

            return result;
        }

        private static void EnqueueFallThrough(
            BoundedStateWorklist worklist,
            RecompiledMethodArtifact artifact,
            CilBodyAnalysisResult result,
            int sourceIndex,
            int depth,
            int count)
        {
            var next = sourceIndex + 1;
            if (next < count)
                QueueSuccessor(worklist, artifact, result, sourceIndex, next, depth);
            else
                RegisterIssue(result, artifact.InstructionOrigins, sourceIndex, $"control flow runs off the method end at il-index {sourceIndex}");
        }

        private static void QueueSuccessor(
            BoundedStateWorklist worklist,
            RecompiledMethodArtifact artifact,
            CilBodyAnalysisResult result,
            int sourceIndex,
            int targetIndex,
            int depth)
        {
            var discovered = worklist.GetDiscoveredDepths(targetIndex);
            if (discovered.Contains(depth))
                return;
            if (discovered.Count >= MaxStatesPerInstruction)
            {
                RegisterIssue(result, artifact.InstructionOrigins, sourceIndex, $"state explosion on edge {sourceIndex}->{targetIndex}: exceeded {MaxStatesPerInstruction} incoming depths");
                return;
            }

            if (discovered.Count > 0)
            {
                RegisterIssue(
                    result,
                    artifact.InstructionOrigins,
                    sourceIndex,
                    $"stack-depth merge mismatch on edge {sourceIndex}->{targetIndex}: {string.Join("/", discovered.OrderBy(q => q))} vs {depth}");
                if (targetIndex >= 0)
                    result.IssueInstructionIndices.Add(targetIndex);
            }

            worklist.TryEnqueue(targetIndex, depth);
        }

        private static bool TryGetTargetIndex(
            object operand,
            IReadOnlyDictionary<CilInstruction, int> instructionIndexByInstruction,
            out int targetIndex)
        {
            targetIndex = -1;
            if (!(operand is CilInstructionLabel label) || label.Instruction == null)
                return false;
            return instructionIndexByInstruction.TryGetValue(label.Instruction, out targetIndex);
        }

        private static void RegisterIssue(
            CilBodyAnalysisResult result,
            IReadOnlyList<VMInstruction> instructionOrigins,
            int instructionIndex,
            string message)
        {
            result.TotalIssues++;
            if (instructionIndex >= 0)
                result.IssueInstructionIndices.Add(instructionIndex);
            if (instructionOrigins != null &&
                instructionIndex >= 0 &&
                instructionIndex < instructionOrigins.Count &&
                instructionOrigins[instructionIndex] != null)
            {
                var vmByte = instructionOrigins[instructionIndex].VmByte;
                if (!result.IssuesByVmByte.TryGetValue(vmByte, out var count))
                    count = 0;
                result.IssuesByVmByte[vmByte] = count + 1;
            }

            if (result.Messages.Count < 32)
                result.Messages.Add(message);
        }

        private static bool TryGetStackEffect(
            VMMethod vmMethod, CilMethodBody body, CilInstruction instruction, out int pop, out int push)
        {
            pop = 0;
            push = 0;

            switch (instruction.OpCode.Code)
            {
                // The opcode table says "clears the stack" (-1) for these; the caller checks the depth.
                case CilCode.Leave:
                case CilCode.Leave_S:
                case CilCode.Endfinally:
                    return true;

                case CilCode.Call:
                case CilCode.Callvirt:
                {
                    var descriptor = instruction.Operand as IMethodDescriptor;
                    var sig = descriptor?.Signature ?? descriptor?.Resolve()?.Signature;
                    if (sig == null)
                        return false;

                    pop = sig.ParameterTypes.Count + ((instruction.OpCode.Code == CilCode.Callvirt || sig.HasThis) ? 1 : 0);
                    push = string.Equals(sig.ReturnType?.FullName, "System.Void", StringComparison.Ordinal) ? 0 : 1;
                    return true;
                }

                case CilCode.Newobj:
                {
                    var descriptor = instruction.Operand as IMethodDescriptor;
                    var sig = descriptor?.Signature ?? descriptor?.Resolve()?.Signature;
                    if (sig == null)
                        return false;

                    pop = sig.ParameterTypes.Count;
                    push = 1;
                    return true;
                }

                case CilCode.Ret:
                    pop = string.Equals(vmMethod?.Parent?.Signature?.ReturnType?.FullName, "System.Void", StringComparison.Ordinal) ? 0 : 1;
                    return true;

                default:
                    // Everything else has a fixed effect that the opcode itself declares.
                    try
                    {
                        pop = instruction.GetStackPopCount(body);
                        push = instruction.GetStackPushCount();
                        return pop >= 0;
                    }
                    catch (ArgumentException)
                    {
                        return false;
                    }
            }
        }
    }

    internal sealed class CilBodyAnalysisResult
    {
        public int TotalIssues { get; set; }
        public int MaxObservedDepth { get; set; }
        public Dictionary<int, int> IssuesByVmByte { get; } = new Dictionary<int, int>();
        public List<string> Messages { get; } = new List<string>();
        public HashSet<int> IssueInstructionIndices { get; } = new HashSet<int>();
    }
}
