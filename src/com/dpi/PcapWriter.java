package com.dpi;

import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Writes packets to a standard little-endian PCAP file.
 */
public class PcapWriter implements AutoCloseable {
    private OutputStream out;

    public boolean open(String filename, byte[] globalHeader) {
        try {
            out = new BufferedOutputStream(new FileOutputStream(filename));
            if (globalHeader != null && globalHeader.length == 24) {
                out.write(globalHeader);
            } else {
                ByteBuffer bb = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
                bb.putInt(0xa1b2c3d4);
                bb.putShort((short) 2);
                bb.putShort((short) 4);
                bb.putInt(0);
                bb.putInt(0);
                bb.putInt(65535);
                bb.putInt(1); // Ethernet
                out.write(bb.array());
            }
            return true;
        } catch (IOException e) {
            System.err.println("Error opening output PCAP file: " + e.getMessage());
            return false;
        }
    }

    public synchronized void writePacket(PacketJob job) throws IOException {
        if (out == null || job.data == null) return;
        ByteBuffer bb = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt((int) job.tsSec);
        bb.putInt((int) job.tsUsec);
        bb.putInt(job.data.length);
        bb.putInt(job.data.length);
        out.write(bb.array());
        out.write(job.data);
    }

    @Override
    public void close() {
        if (out != null) {
            try {
                out.flush();
                out.close();
            } catch (IOException ignored) {
            }
            out = null;
        }
    }
}
