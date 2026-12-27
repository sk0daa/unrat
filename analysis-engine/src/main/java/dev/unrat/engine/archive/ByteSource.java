package dev.unrat.engine.archive;

import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** Random-access, read-only view over archive bytes held in a file or in memory. */
public interface ByteSource extends Closeable {
    long size() throws IOException;

    /** Reads exactly {@code length} bytes at {@code position}. */
    byte[] read(long position, int length) throws IOException;

    @Override
    default void close() throws IOException {}

    /** A part of another source. Closing it leaves the other source open. */
    static ByteSource slice(ByteSource source, long offset, long length) {
        return new ByteSource() {
            @Override
            public long size() {
                return length;
            }

            @Override
            public byte[] read(long position, int count) throws IOException {
                if (position < 0 || count < 0 || position > length - count) throw new EOFException("Read outside archive bounds");
                return source.read(offset + position, count);
            }
        };
    }

    static ByteSource of(byte[] data) {
        return new ByteSource() {
            @Override
            public long size() {
                return data.length;
            }

            @Override
            public byte[] read(long position, int length) throws IOException {
                if (position < 0 || length < 0 || position + length > data.length) {
                    throw new EOFException("Read outside archive bounds");
                }
                byte[] out = new byte[length];
                System.arraycopy(data, (int) position, out, 0, length);
                return out;
            }
        };
    }

    static ByteSource of(Path file) throws IOException {
        FileChannel channel = FileChannel.open(file, StandardOpenOption.READ);
        return new ByteSource() {
            @Override
            public long size() throws IOException {
                return channel.size();
            }

            @Override
            public byte[] read(long position, int length) throws IOException {
                if (position < 0 || length < 0 || position + length > channel.size()) {
                    throw new EOFException("Read outside archive bounds");
                }
                ByteBuffer buffer = ByteBuffer.allocate(length);
                while (buffer.hasRemaining()) {
                    int n = channel.read(buffer, position + buffer.position());
                    if (n < 0) throw new EOFException("Archive truncated");
                }
                return buffer.array();
            }

            @Override
            public void close() throws IOException {
                channel.close();
            }
        };
    }
}
