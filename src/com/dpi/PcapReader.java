package com.dpi;

import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads packets from a standard PCAP file.
 */
public class PcapReader implements AutoCloseable {
    public static class RawPacket {
        public long tsSec;
        public long tsUsec;
        public int inclLen;
        public int origLen;
        public byte[] data;
    }

    private DataInputStream in;
    private ByteOrder byteOrder = ByteOrder.LITTLE_ENDIAN;
    private byte[] globalHeader = new byte[24];
    private int snaplen;
    private int network;

    public boolean open(String filename) {
        try {
            in = new DataInputStream(new BufferedInputStream(new FileInputStream(filename)));
            in.readFully(globalHeader);

            int magic = ByteBuffer.wrap(globalHeader, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            if (magic == 0xa1b2c3d4) {
                byteOrder = ByteOrder.LITTLE_ENDIAN;
            } else if (magic == 0xd4c3b2a1) {
                byteOrder = ByteOrder.BIG_ENDIAN;
            } else {
                System.err.println("Error: Invalid PCAP magic number: 0x" + Integer.toHexString(magic));
                close();
                return false;
            }

            ByteBuffer bb = ByteBuffer.wrap(globalHeader).order(byteOrder);
            bb.position(16);
            this.snaplen = bb.getInt();
            this.network = bb.getInt();
            return true;
        } catch (IOException e) {
            System.err.println("Error opening PCAP file: " + e.getMessage());
            return false;
        }
    }

    public byte[] getGlobalHeader() {
        return globalHeader;
    }

    public int getSnaplen() {
        return snaplen;
    }

    public int getNetwork() {
        return network;
    }

    public boolean readNextPacket(RawPacket pkt) {
        if (in == null) return false;
        byte[] hdr = new byte[16];
        try {
            in.readFully(hdr);
        } catch (EOFException e) {
            return false;
        } catch (IOException e) {
            System.err.println("Error reading packet header: " + e.getMessage());
            return false;
        }

        ByteBuffer bb = ByteBuffer.wrap(hdr).order(byteOrder);
        pkt.tsSec = Integer.toUnsignedLong(bb.getInt());
        pkt.tsUsec = Integer.toUnsignedLong(bb.getInt());
        pkt.inclLen = bb.getInt();
        pkt.origLen = bb.getInt();

        if (pkt.inclLen < 0 || pkt.inclLen > 65535) {
            System.err.println("Invalid packet length: " + pkt.inclLen);
            return false;
        }

        pkt.data = new byte[pkt.inclLen];
        try {
            in.readFully(pkt.data);
        } catch (IOException e) {
            System.err.println("Error reading packet data: " + e.getMessage());
            return false;
        }
        return true;
    }

    @Override
    public void close() {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
            }
            in = null;
        }
    }
}
