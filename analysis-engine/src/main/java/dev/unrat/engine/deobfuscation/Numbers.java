package dev.unrat.engine.deobfuscation;

import org.objectweb.asm.Opcodes;

/** Arithmetic exactly as the JVM defines it. */
final class Numbers implements Opcodes {
    private Numbers() {}

    /** Result of a two-operand instruction, or null when {@code op} is not one. Long shifts take a long count. */
    static Object binary(int op, Object x, Object y) {
        if (x instanceof Integer a && y instanceof Integer b) {
            return switch (op) {
                case IADD -> a + b;
                case ISUB -> a - b;
                case IMUL -> a * b;
                case IDIV -> a / b;
                case IREM -> a % b;
                case ISHL -> a << b;
                case ISHR -> a >> b;
                case IUSHR -> a >>> b;
                case IAND -> a & b;
                case IOR -> a | b;
                case IXOR -> a ^ b;
                default -> null;
            };
        }
        if (x instanceof Long a && y instanceof Long b) {
            return switch (op) {
                case LADD -> a + b;
                case LSUB -> a - b;
                case LMUL -> a * b;
                case LDIV -> a / b;
                case LREM -> a % b;
                case LSHL -> a << b;
                case LSHR -> a >> b;
                case LUSHR -> a >>> b;
                case LAND -> a & b;
                case LOR -> a | b;
                case LXOR -> a ^ b;
                case LCMP -> Long.compare(a, b);
                default -> null;
            };
        }
        if (x instanceof Float a && y instanceof Float b) {
            return switch (op) {
                case FADD -> a + b;
                case FSUB -> a - b;
                case FMUL -> a * b;
                case FDIV -> a / b;
                case FREM -> a % b;
                case FCMPL, FCMPG -> a.isNaN() || b.isNaN() ? (op == FCMPG ? 1 : -1) : a > b ? 1 : a.floatValue() == b.floatValue() ? 0 : -1;
                default -> null;
            };
        }
        if (x instanceof Double a && y instanceof Double b) {
            return switch (op) {
                case DADD -> a + b;
                case DSUB -> a - b;
                case DMUL -> a * b;
                case DDIV -> a / b;
                case DREM -> a % b;
                case DCMPL, DCMPG -> a.isNaN() || b.isNaN() ? (op == DCMPG ? 1 : -1) : a > b ? 1 : a.doubleValue() == b.doubleValue() ? 0 : -1;
                default -> null;
            };
        }
        return null;
    }

    static Object convert(int op, Object v) {
        Number n = (Number) v;
        return switch (op) {
            case I2L, F2L, D2L -> n.longValue();
            case I2F, L2F, D2F -> n.floatValue();
            case I2D, L2D, F2D -> n.doubleValue();
            case L2I, F2I, D2I -> n.intValue();
            case I2B -> (int) (byte) n.intValue();
            case I2C -> (int) (char) n.intValue();
            case I2S -> (int) (short) n.intValue();
            default -> null;
        };
    }

    /** Outcome of an integer comparison jump. Single-operand jumps compare with zero. */
    static boolean test(int op, int a, int b) {
        return switch (op) {
            case IFEQ, IF_ICMPEQ -> a == b;
            case IFNE, IF_ICMPNE -> a != b;
            case IFLT, IF_ICMPLT -> a < b;
            case IFGE, IF_ICMPGE -> a >= b;
            case IFGT, IF_ICMPGT -> a > b;
            default -> a <= b;
        };
    }
}
