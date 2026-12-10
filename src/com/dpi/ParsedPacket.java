package com.dpi;

/**
 * Parsed packet metadata.
 */
public class ParsedPacket {
    public boolean hasEth = false;
    public int etherType = 0;

    public boolean hasIp = false;
    public int ipVersion = 0;
    public int srcIp = 0;
    public int dstIp = 0;
    public int protocol = 0;
    public int ttl = 0;

    public boolean hasTcp = false;
    public boolean hasUdp = false;
    public int srcPort = 0;
    public int dstPort = 0;
    public int tcpFlags = 0;

    public int ethOffset = 0;
    public int ipOffset = 0;
    public int transportOffset = 0;
    public int payloadOffset = 0;
    public int payloadLength = 0;
}
