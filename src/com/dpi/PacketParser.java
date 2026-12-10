package com.dpi;

/**
 * Parses Ethernet, IPv4, TCP, and UDP headers from raw packet bytes.
 */
public final class PacketParser {
    private static final int ETH_HEADER_LEN = 14;
    private static final int ETHERTYPE_IPV4 = 0x0800;
    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    private PacketParser() {}

    public static boolean parse(byte[] data, ParsedPacket out) {
        if (data == null || data.length < ETH_HEADER_LEN) {
            return false;
        }

        out.ethOffset = 0;
        out.hasEth = true;
        out.etherType = ((data[12] & 0xFF) << 8) | (data[13] & 0xFF);

        if (out.etherType != ETHERTYPE_IPV4) {
            return false;
        }

        int ipOff = ETH_HEADER_LEN;
        if (data.length < ipOff + 20) {
            return false;
        }

        int versionIhl = data[ipOff] & 0xFF;
        out.ipVersion = (versionIhl >>> 4) & 0x0F;
        if (out.ipVersion != 4) {
            return false;
        }

        int ihl = (versionIhl & 0x0F) * 4;
        if (ihl < 20 || data.length < ipOff + ihl) {
            return false;
        }

        out.hasIp = true;
        out.ipOffset = ipOff;
        out.ttl = data[ipOff + 8] & 0xFF;
        out.protocol = data[ipOff + 9] & 0xFF;
        out.srcIp = readIntBE(data, ipOff + 12);
        out.dstIp = readIntBE(data, ipOff + 16);

        int transOff = ipOff + ihl;
        out.transportOffset = transOff;

        if (out.protocol == PROTO_TCP) {
            if (data.length < transOff + 20) {
                return false;
            }
            out.hasTcp = true;
            out.srcPort = readShortBE(data, transOff);
            out.dstPort = readShortBE(data, transOff + 2);
            int dataOffset = ((data[transOff + 12] & 0xFF) >>> 4) * 4;
            if (dataOffset < 20 || data.length < transOff + dataOffset) {
                return false;
            }
            out.tcpFlags = data[transOff + 13] & 0xFF;
            out.payloadOffset = transOff + dataOffset;
            out.payloadLength = data.length - out.payloadOffset;
            return true;
        } else if (out.protocol == PROTO_UDP) {
            if (data.length < transOff + 8) {
                return false;
            }
            out.hasUdp = true;
            out.srcPort = readShortBE(data, transOff);
            out.dstPort = readShortBE(data, transOff + 2);
            out.payloadOffset = transOff + 8;
            out.payloadLength = data.length - out.payloadOffset;
            return true;
        }

        return false;
    }

    private static int readShortBE(byte[] data, int off) {
        return ((data[off] & 0xFF) << 8) | (data[off + 1] & 0xFF);
    }

    private static int readIntBE(byte[] data, int off) {
        return ((data[off] & 0xFF) << 24) |
               ((data[off + 1] & 0xFF) << 16) |
               ((data[off + 2] & 0xFF) << 8) |
               (data[off + 3] & 0xFF);
    }
}
