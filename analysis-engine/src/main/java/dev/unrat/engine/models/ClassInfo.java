package dev.unrat.engine.models;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Everything learned about one class file from its bytes. */
public final class ClassInfo {
    public enum Status { OK, PARTIAL, FAILED }

    /** Entry path, including any enclosing archives ("META-INF/jars/lib.jar!/a/B.class"). */
    public final String id;
    /** What the code was compiled from or for: "java", "android", "dotnet", "il2cpp" or "native". */
    public String language = "java";
    /** Path of the enclosing nested archive, or "" for the root. */
    public final String archive;
    public String name;
    public int access;
    public int major;
    public String superName;
    public List<String> interfaces = List.of();
    public String sourceFile;
    public String outer;
    public final List<MethodInfo> methods = new ArrayList<>();
    public final List<FieldInfo> fields = new ArrayList<>();
    public final Set<String> annotations = new LinkedHashSet<>();
    public final Set<String> references = new LinkedHashSet<>();
    public Status status = Status.OK;
    public String error;
    public int size;
    public String sha256 = "";
    /** Digest that ignores debug data, frames and member order. */
    public String structure = "";

    public ClassInfo(String id, String archive) {
        this.id = id;
        this.archive = archive;
    }

    public String topLevel() {
        int dollar = name.indexOf('$', name.lastIndexOf('/') + 2);
        return dollar > 0 ? name.substring(0, dollar) : name;
    }

    public String kind() {
        if ((access & 0x2000) != 0) return "annotation";
        if ((access & 0x0200) != 0) return "interface";
        if ((access & 0x4000) != 0) return "enum";
        if ("java/lang/Record".equals(superName)) return "record";
        return "class";
    }

    public static String packageOf(String internalName) {
        int slash = internalName.lastIndexOf('/');
        return slash < 0 ? "" : internalName.substring(0, slash);
    }

    public record FieldInfo(String name, String desc, int access) {}

    /** {@code line} is the original debug line, or -1 when the class carries none. */
    public record Call(String owner, String name, String desc, int offset, int line, boolean handle) {}

    public record Text(String value, int offset, int line) {}

    public static final class MethodInfo {
        public final String name;
        public final String desc;
        public final int access;
        public int instructions;
        public int firstLine = -1;
        public final List<Call> calls = new ArrayList<>();
        public final List<Call> fieldRefs = new ArrayList<>();
        public final List<Text> strings = new ArrayList<>();
        /** True for the pseudo-member that holds constants recovered from an unreadable class. */
        public boolean synthesized;

        public MethodInfo(String name, String desc, int access) {
            this.name = name;
            this.desc = desc;
            this.access = access;
        }
    }
}
