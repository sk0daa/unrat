package dev.unrat.engine;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;

/** Worker entrypoint. Requests arrive on stdin and responses leave on stdout, one JSON object per line. */
public final class Main {
    private Main() {}

    public static final String VERSION = "0.1.0";

    public static void main(String[] args) throws IOException {
        OutputStream protocol = new FileOutputStream(FileDescriptor.out);
        // Stray library output must never corrupt the protocol stream.
        System.setOut(new PrintStream(OutputStream.nullOutputStream()));
        new Server(System.in, protocol).run();
        System.exit(0);
    }
}
