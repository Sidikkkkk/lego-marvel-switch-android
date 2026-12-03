package org.sidikkkkk.switchport;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

public final class StartupReplayTest {
    public static void main(String[] args) throws Exception {
        if (args.length == 1) {
            Path dir = Path.of(args[0]);
            try (var meta = Files.newInputStream(dir.resolve("main.npdm")); var replay = new StartupReplay(meta)) {
                var audit = new NsoImportAudit(replay);
                Path main = dir.resolve("main");
                try (var in = Files.newInputStream(main)) {
                    NsoHeader.inspectFolderMain(in, Files.size(main), 192L << 20, audit);
                }
                try (var files = Files.list(dir)) {
                    for (Path file : files.sorted().toList()) {
                        if (file.equals(main) || !Files.isRegularFile(file)) continue;
                        try (var in = new BufferedInputStream(Files.newInputStream(file))) {
                            NsoHeader.inspectExportModule(in, Files.size(file), 192L << 20, audit,
                                    file.getFileName().toString());
                        }
                    }
                }
                System.out.println(replay.run());
            }
            return;
        }
        // A small guest calls QueryMemory for zero, reads its size and branches to main.
        String result = fixture(0xd40000c1, 0x910003e0, 0xf94007e3, 0xd61f0060);
        check(result.contains(".text main+0x0") && result.contains("QueryMemory 1"), result);
        result = fixture(0xd40004e1, 0x910003e0, 0xf94007e3, 0xd61f0060);
        check(result.contains("SVC 0x27") && !result.contains(".text main+"), result);
        result = fixture(0xd40000c1, 0xd2800000, 0xf94007e3, 0xd61f0060);
        check(result.contains("Buffer keluaran") && result.contains("QueryMemory 0"), result);
        // An interrupt which is not SVC must never enter the service dispatcher.
        result = fixture(0xd4200000, 0x910003e0, 0xf94007e3, 0xd61f0060);
        check(result.contains("Exception") && result.contains("QueryMemory 0"), result);
        ByteBuffer fault = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN);
        fault.putInt(0xd2800808).putInt(0xd2800049).putInt(0xb8697908); // X8=0x40, X9=2
        result = runGuest(fault.array());
        check(result.contains("Baca guest gagal di 0x48 (4 byte)")
                && result.contains("X8=0x40, X9=0x2, alamat hitung=0x48"), result);
        ByteBuffer ipc = ipcFixture();
        result = runGuest(ipc.array());
        check(result.contains("GetService 'unit'"), result);
        ipc.putInt(0x80, 0); // RegisterClient without the PID descriptor.
        result = runGuest(ipc.array());
        check(result.contains("IPC sm: belum didukung") && !result.contains("GetService"), result);
        int[] proxy = {6, 0x8000000e, 3, 0, 0, 0xffff8001, 0, 0, 0x180001, 1,
                0, 0, 0x49434653, 1, 0, 0, 0, 0};
        result = appletFixture(proxy, 1);
        check(result.contains("handle event 1") && result.contains(".text main+0x0")
                && result.contains("APM 1, OpenApplicationProxy 1, objek applet 1"), result);
        result = appletFixture(proxy, 2); // Window controller opened. Self controller was never issued.
        check(result.contains("objek 5, perintah 91") && result.contains("handle event 0"), result);
        proxy[5] = 0;
        result = appletFixture(proxy, 1);
        check(result.contains("IPC appletOE") && result.contains("OpenApplicationProxy 0"), result);
        byte[] malformed = new byte[128];
        try (var unused = new StartupReplay(new ByteArrayInputStream(malformed))) {
            throw new AssertionError("Accepted malformed META");
        } catch (IOException expected) {
            check(expected.getMessage().contains("META"), expected.toString());
        }
        System.out.println("Startup replay fixtures passed");
    }

    private static String fixture(int svc, int output, int load, int branch) throws IOException {
        ByteBuffer code = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        code.putInt(0xd100c3ff).putInt(output).putInt(0xd2800002).putInt(svc).putInt(load).putInt(branch);
        return runGuest(code.array());
    }

    private static ByteBuffer ipcFixture() {
        ByteBuffer code = ByteBuffer.allocate(0xe8).order(ByteOrder.LITTLE_ENDIAN);
        int[] instructions = {
            0x10000381, 0xd40003e1, 0xaa0103f3, 0xd53bd074, // Connect to sm: and locate the TLR.
            0x1000034a, 0xaa1403eb, 0xd280010c,             // Copy the registration packet.
            0xf8408549, 0xf8008569, 0xf100058c, 0x54ffffa1,
            0xaa1303e0, 0xd4000421, 0xb9401289,             // SendSyncRequest and load SFCO magic.
            0x5288ca6a, 0x72a9e86a, 0x6b0a013f, 0x54000141,
            0x1000038a, 0xaa1403eb, 0xd28000cc,             // Copy the GetService packet.
            0xf8408549, 0xf8008569, 0xf100058c, 0x54ffffa1,
            0xaa1303e0, 0xd4000421, 0xd4200000
        };
        for (int word : instructions) code.putInt(word);
        code.putInt(0x70, 0x003a6d73);
        code.putInt(0x78, 6).putInt(0x7c, 0x8000000a).putInt(0x80, 1);
        code.putInt(0x98, 0x49434653).putInt(0x9c, 1);
        code.putInt(0xb8, 6).putInt(0xbc, 10).putInt(0xc8, 0x49434653);
        code.putInt(0xcc, 1).putInt(0xd0, 1).putInt(0xd8, 0x74696e75); // "unit"
        return code;
    }

    private static String appletFixture(int[] proxy, int getter) throws IOException {
        int magic = 0x49434653;
        int[][] packets = {
            {6, 0x8000000a, 1, 0, 0, 0, 0, 0, magic, 1, 0, 0, 0, 0},
            {6, 10, 0, 0, magic, 1, 1, 0, 0x006d7061, 0},             // GetService apm
            {6, 10, 0, 0, magic, 1, 1, 0, 0x6c707061, 0x454f7465},   // GetService appletOE
            {5, 8, 0, 0, magic, 0, 0, 0},                           // Convert to domain
            proxy,
            {6, 12, 0, 0, 0x100001, 2, 0, 0, magic, 1, getter, 0},
            {6, 12, 0, 0, 0x100001, 5, 0, 0, magic, 1, 91, 0}
        };
        ByteBuffer guest = ByteBuffer.allocate(2048).order(ByteOrder.LITTLE_ENDIAN);
        int port = 1024, data = port + 16;
        guest.putInt(port, 0x003a6d73); // sm:
        guest.putInt(0x10000001 | (port << 3)); // ADR X1, port (aligned byte offset)
        guest.putInt(0xd40003e1).putInt(0xd53bd074); // ConnectToNamedPort, MRS X20, TPIDRRO_EL0
        for (int i = 0; i < packets.length; ++i) {
            int[] words = packets[i];
            guest.putInt(0x1000000a | ((data - guest.position()) << 3)); // ADR X10, packet
            for (int j = 0; j < words.length; ++j) {
                guest.putInt(data + j * 4, words[j]);
                guest.putInt(0xb9400149 | (j << 10)); // LDR W9, [X10, #j*4]
                guest.putInt(0xb9000289 | (j << 10)); // STR W9, [X20, #j*4]
            }
            int handle = i < 3 ? 2 : 5;
            guest.putInt(0xd2800000 | (handle << 5)).putInt(0xd4000421); // SendSyncRequest
            data += words.length * 4;
        }
        // Inspect the returned copy descriptor and first guest handle before branching to main.
        guest.putInt(0xb9400a89).putInt(0x7100093f).putInt(0x540000c1);
        guest.putInt(0xb9400e89).putInt(0x7104013f).putInt(0x54000061);
        guest.putInt(0xd2c00029).putInt(0xd61f0120);
        guest.putInt(0xd4200000);
        if (guest.position() >= port) throw new AssertionError("Fixture code overlaps packet data");
        return runGuest(guest.array());
    }

    private static String runGuest(byte[] code) throws IOException {
        int size = code.length;
        byte[] meta = new byte[128];
        ByteBuffer.wrap(meta).order(ByteOrder.LITTLE_ENDIAN).putInt(0, 0x4154454d)
                .put(12, (byte)7).put(14, (byte)44).putInt(28, 0x10000);
        var segments = new NsoHeader.Segment[] {
            new NsoHeader.Segment(".text", 0, size, 0, size, false, null),
            new NsoHeader.Segment(".rodata", 0, 0, size, 0, false, null),
            new NsoHeader.Segment(".data", 0, 0, size, 0, false, null)
        };
        try (var replay = new StartupReplay(new ByteArrayInputStream(meta))) {
            replay.stage("main", new byte[size], segments, size);
            replay.stage("rtld", code, segments, size);
            return replay.run();
        }
    }

    private static void check(boolean ok, String actual) {
        if (!ok) throw new AssertionError(actual);
    }
}
