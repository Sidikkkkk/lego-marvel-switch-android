package org.sidikkkkk.switchport;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/** Private to one folder inspection and its worker thread. */
final class StartupReplay implements AutoCloseable {
    private long handle;
    private int modules;
    private long mainText, mainSize, rtld;
    private final int stackSize, priority, systemResourceSize;
    private String failure;

    StartupReplay(InputStream metadata) throws IOException {
        byte[] meta = new byte[0x80];
        new DataInputStream(metadata).readFully(meta);
        ByteBuffer header = ByteBuffer.wrap(meta).order(ByteOrder.LITTLE_ENDIAN);
        if (header.getInt(0) != 0x4154454d || (meta[12] & 15) != 7) {
            throw new IOException("Profil META AArch64 39-bit belum didukung untuk input ini.");
        }
        systemResourceSize = header.getInt(0x14);
        priority = meta[14] & 255;
        stackSize = header.getInt(28);
        if (priority > 63 || stackSize <= 0 || stackSize > 16 * 1024 * 1024 || (stackSize & 4095) != 0) {
            throw new IOException("Prioritas atau ukuran stack META di luar batas replay.");
        }
        try {
            System.loadLibrary("startup_replay");
            handle = create();
        } catch (UnsatisfiedLinkError error) {
            throw new IOException("Mesin replay tidak tersedia untuk ABI atau build ini.", error);
        }
    }

    void stage(String name, byte[] image, NsoHeader.Segment[] segments, long bssEnd) {
        if (failure != null) return;
        if (image == null || modules >= 16) {
            fail("Buffer modul atau kapasitas peta replay tidak tersedia.");
            return;
        }
        long base = (1L + modules) << 32;
        try {
            for (int i = 0; i < segments.length; ++i) {
                NsoHeader.Segment s = segments[i];
                long size = (i == 2 ? Math.max(s.memoryEnd(), bssEnd) : s.memoryEnd()) - s.memoryOffset();
                if (size == 0) continue;
                if (size < 0 || s.memoryOffset() > image.length || size > image.length - s.memoryOffset()
                        || (s.memoryOffset() & 4095) != 0) {
                    throw new IOException("Rentang segmen tidak cocok dengan peta halaman replay.");
                }
                map(handle, base + s.memoryOffset(), size, i == 2 ? 4 : 3,
                        i == 0 ? 5 : i == 1 ? 1 : 3, image, (int) s.memoryOffset(), (int) s.unpackedSize());
            }
            if (name.equals("main")) {
                mainText = base + segments[0].memoryOffset();
                mainSize = segments[0].unpackedSize();
            } else if (name.equals("rtld")) {
                rtld = base + segments[0].memoryOffset();
            }
            ++modules;
        } catch (IOException error) {
            fail(name + " — " + error.getMessage());
        }
    }

    void fail(String reason) {
        if (failure == null) failure = reason;
    }

    String run() throws InterruptedIOException {
        if (failure != null) return "Replay dilewati. " + failure;
        if (mainSize < 4 || rtld == 0) return "Replay memerlukan main dan rtld yang terverifikasi.";
        try {
            start(handle, rtld, mainText, mainSize, stackSize, priority, systemResourceSize);
            // Return to Java between slices for cancellation. The native engine also bounds each slice.
            for (int i = 0; i < 512; ++i) {
                if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("Replay dibatalkan.");
                String result = step(handle);
                if (result != null) return result;
            }
            return "Replay berhenti pada batas kerja. " + status(handle);
        } catch (InterruptedIOException error) {
            throw error;
        } catch (IOException error) {
            return "Replay berhenti. " + error.getMessage() + ". " + status(handle);
        }
    }

    @Override public void close() {
        if (handle != 0) {
            destroy(handle);
            handle = 0;
        }
    }

    private static native long create() throws IOException;
    private static native void map(long h, long base, long size, int type, int permission,
                                   byte[] bytes, int offset, int length) throws IOException;
    private static native void start(long h, long pc, long main, long mainSize, int stack, int priority, int systemResourceSize) throws IOException;
    private static native String step(long h) throws IOException;
    private static native String status(long h);
    private static native void destroy(long h);
}
