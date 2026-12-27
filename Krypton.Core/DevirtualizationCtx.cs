using System;
using System.Collections.Generic;
using System.Linq;
using AsmResolver.DotNet;
using Krypton.Core.Architecture;
using Krypton.Core.Parser;
using Krypton.Core.Payload;
using Krypton.Core.PatternMatching;

namespace Krypton.Core
{
    public class DevirtualizationCtx
    {
        public DevirtualizationCtx(DevirtualizationOptions Options)
        {
            this.Options = Options;
            Module = ModuleDefinition.FromFile(Options.FilePath);
        }

        public DevirtualizationOptions Options { get; set; }

        // Steps that were allowed to run the target and got nothing from it
        public ISet<string> FailedCaptures { get; } = new SortedSet<string>(StringComparer.Ordinal);
        public ModuleDefinition Module { get; set; }
        public VmResourceData ResourceData { get; set; }
        public ResourceParser Parser { get; set; }
        public VmPayloadBlob PayloadBlob { get; set; }
        public VmPayloadLayout PayloadLayout { get; set; }
        public OperandModel OperandModel { get; set; }
        public PatternMatcher PatternMatcher { get; set; }
        public IList<VMMethod> VirtualizedMethods { get; set; }
        public MethodDefinition OpcodeHandlerMethod { get; set; }
        public IDictionary<int, int> OpcodeHandlerIndices { get; set; }

        // False when the dispatcher candidate failed validation. Every inference
        // that reads the opcode handler must stay silent rather than emit
        // high-confidence mappings derived from an unrelated method.
        public bool HandlerEvidenceEnabled { get; set; } = true;
        public string DispatcherValidationSummary { get; set; }

        // Mappings proven from metadata signatures and payload operand encoding.
        // These are independent of the opcode table, so circular inference is not
        // allowed to overturn them however the surrounding bytes move.
        public ISet<int> AnchoredOpcodes { get; } = new HashSet<int>();
        public IDictionary<int, OpcodeMappingConfidence> OpcodeConfidence { get; set; }
        public int ReplacedMethodCount { get; set; }

        // Bytes that have other values which fit as well (byte -> those values).
        public IDictionary<int, IReadOnlyList<VMOpCode>> OpcodeAlternatives { get; } =
            new Dictionary<int, IReadOnlyList<VMOpCode>>();

        // Hidden calls, strings and resources recovered outside the VM pipeline.
        public int RecoveredItemCount { get; set; }

        // Changes made by PostDeobfuscation: names, control flow, inlined constants.
        public int CleanedItemCount { get; set; }
        public IResourceReader ResourceReader { get; set; }
        public IList<IResourceReader> ResourceReaders { get; set; }
        public IDispatcherLocator DispatcherLocator { get; set; }
        public IOpcodeMapper OpcodeMapper { get; set; }
        public IInstructionDecoder InstructionDecoder { get; set; }
        public IVmSemanticValidator VmSemanticValidator { get; set; }
        public ICilLowerer CilLowerer { get; set; }
        public IList<IVmPayloadParser> PayloadParsers { get; set; }
        public IList<IOperandModelExtractor> OperandModelExtractors { get; set; }

        public byte[] GetOperandTypes()
        {
            if (PayloadLayout?.Operands != null && PayloadLayout.Operands.Length > 0)
                return PayloadLayout.Operands;
            if (Parser?.Operands != null)
                return Parser.Operands;
            return Array.Empty<byte>();
        }

        public bool TryGetOperandType(int vmByte, out byte operandType)
        {
            if (OperandModel != null && OperandModel.TryGetDescriptor(vmByte, out var descriptor))
            {
                operandType = descriptor.OperandType;
                return true;
            }

            var operands = GetOperandTypes();
            if (vmByte >= 0 && vmByte < operands.Length)
            {
                operandType = operands[vmByte];
                return true;
            }

            operandType = 0;
            return false;
        }

        public IReadOnlyList<VmMethodLayout> GetMethodLayouts()
        {
            if (PayloadLayout?.Methods != null && PayloadLayout.Methods.Count > 0)
                return PayloadLayout.Methods;

            if (Parser?.MethodKeys == null || Parser.MethodKeys.Length == 0)
                return Array.Empty<VmMethodLayout>();

            var methodSizes = Parser.MethodSizes ?? Array.Empty<int>();
            return Parser.MethodKeys
                .Select((methodKey, index) =>
                    new VmMethodLayout(index, methodKey, index < methodSizes.Length ? methodSizes[index] : 0))
                .ToArray();
        }
    }
}
