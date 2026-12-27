package dev.unrat.engine.bytecode;

import dev.unrat.engine.decompiler.SourceDecompiler;
import java.io.IOException;

/** Text for code that is not a Java class: recovered source, and an exact listing. */
public interface CodeText {
    SourceDecompiler.Source source() throws IOException;

    BytecodePrinter.Listing listing() throws IOException;
}
