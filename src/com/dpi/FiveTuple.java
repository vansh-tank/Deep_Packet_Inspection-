package com.dpi;

import java.util.Objects;

/**
 * Five-Tuple: Uniquely identifies a network connection/flow.
 */
public final class FiveTuple {
    public final int srcIp;
    public final int dstIp;
    public final int srcPort;   // unsigned 16-bit (0..65535)
    public final int dstPort;   // unsigned 16-bit (0..65535)
    public final int protocol;  // TCP=6, UDP=17

    public FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort & 0xFFFF;
        this.dstPort = dstPort & 0xFFFF;
        this.protocol = protocol & 0xFF;
    }

    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    public static String ipToString(int ip) {
        return ((ip >>> 24) & 0xFF) + "." +
               ((ip >>> 16) & 0xFF) + "." +
               ((ip >>> 8) & 0xFF) + "." +
               (ip & 0xFF);
    }

    public static int parseIp(String ipStr) {
        String[] parts = ipStr.trim().split("\\.");
        if (parts.length != 4) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + ipStr);
        }
        int ip = 0;
        for (int i = 0; i < 4; i++) {
            int octet = Integer.parseInt(parts[i]);
            if (octet < 0 || octet > 255) {
                throw new IllegalArgumentException("Invalid IPv4 octet: " + parts[i]);
            }
            ip = (ip << 8) | octet;
        }
        return ip;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple other)) return false;
        return srcIp == other.srcIp &&
               dstIp == other.dstIp &&
               srcPort == other.srcPort &&
               dstPort == other.dstPort &&
               protocol == other.protocol;
    }

    @Override
    public int hashCode() {
        int h = 0;
        h ^= Integer.hashCode(srcIp) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(dstIp) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(srcPort) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(dstPort) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(protocol) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        return h;
    }

    @Override
    public String toString() {
        String proto = protocol == 6 ? "TCP" : (protocol == 17 ? "UDP" : String.valueOf(protocol));
        return ipToString(srcIp) + ":" + srcPort + " -> " + ipToString(dstIp) + ":" + dstPort + " (" + proto + ")";
    }
}
