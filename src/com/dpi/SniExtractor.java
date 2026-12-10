package com.dpi;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts SNI from TLS ClientHello, Host from HTTP requests, and queried domain from DNS.
 */
public final class SniExtractor {
    private SniExtractor() {}

    public static Optional<String> extractTlsSni(byte[] data, int offset, int length) {
        if (data == null || length < 43 || offset + length > data.length) {
            return Optional.empty();
        }
        // TLS Record: ContentType = 0x16 (Handshake)
        if ((data[offset] & 0xFF) != 0x16) {
            return Optional.empty();
        }
        // HandshakeType = 0x01 (ClientHello) at offset + 5
        if ((data[offset + 5] & 0xFF) != 0x01) {
            return Optional.empty();
        }

        int pos = offset + 5 + 4; // skip record header (5) + handshake header (4)
        if (pos + 34 > offset + length) return Optional.empty();

        pos += 2;  // client_version
        pos += 32; // random

        // session_id
        if (pos + 1 > offset + length) return Optional.empty();
        int sessionIdLen = data[pos] & 0xFF;
        pos += 1 + sessionIdLen;

        // cipher_suites
        if (pos + 2 > offset + length) return Optional.empty();
        int cipherSuitesLen = readU16(data, pos);
        pos += 2 + cipherSuitesLen;

        // compression_methods
        if (pos + 1 > offset + length) return Optional.empty();
        int compLen = data[pos] & 0xFF;
        pos += 1 + compLen;

        // extensions
        if (pos + 2 > offset + length) return Optional.empty();
        int extTotalLen = readU16(data, pos);
        pos += 2;

        int extEnd = Math.min(pos + extTotalLen, offset + length);
        while (pos + 4 <= extEnd) {
            int extType = readU16(data, pos);
            int extLen = readU16(data, pos + 2);
            pos += 4;
            if (pos + extLen > extEnd) break;

            if (extType == 0x0000) { // server_name
                if (extLen >= 5) {
                    int nameType = data[pos + 2] & 0xFF;
                    int nameLen = readU16(data, pos + 3);
                    if (nameType == 0 && pos + 5 + nameLen <= extEnd) {
                        return Optional.of(new String(data, pos + 5, nameLen, StandardCharsets.UTF_8));
                    }
                }
            }
            pos += extLen;
        }
        return Optional.empty();
    }

    public static Optional<String> extractHttpHost(byte[] data, int offset, int length) {
        if (data == null || length < 16 || offset + length > data.length) {
            return Optional.empty();
        }
        String payload = new String(data, offset, Math.min(length, 1024), StandardCharsets.ISO_8859_1);
        if (!(payload.startsWith("GET ") || payload.startsWith("POST ") ||
              payload.startsWith("PUT ") || payload.startsWith("HEAD ") ||
              payload.startsWith("DELETE ") || payload.startsWith("OPTIONS "))) {
            return Optional.empty();
        }
        for (String line : payload.split("\r\n")) {
            if (line.length() > 5 && line.substring(0, 5).equalsIgnoreCase("Host:")) {
                String host = line.substring(5).trim();
                int colon = host.indexOf(':');
                if (colon > 0) host = host.substring(0, colon);
                if (!host.isEmpty()) return Optional.of(host);
            }
        }
        return Optional.empty();
    }

    public static Optional<String> extractDnsQuery(byte[] data, int offset, int length) {
        if (data == null || length < 17 || offset + length > data.length) {
            return Optional.empty();
        }
        // Check QR=0 (query) and QDCOUNT >= 1
        int flags = readU16(data, offset + 2);
        if ((flags & 0x8000) != 0) return Optional.empty();
        int qdCount = readU16(data, offset + 4);
        if (qdCount < 1) return Optional.empty();

        int pos = offset + 12;
        int end = offset + length;
        StringBuilder sb = new StringBuilder();
        while (pos < end) {
            int labelLen = data[pos] & 0xFF;
            if (labelLen == 0) break;
            if ((labelLen & 0xC0) != 0) break; // pointer
            pos++;
            if (pos + labelLen > end) return Optional.empty();
            if (sb.length() > 0) sb.append('.');
            sb.append(new String(data, pos, labelLen, StandardCharsets.ISO_8859_1));
            pos += labelLen;
        }
        return sb.length() > 0 ? Optional.of(sb.toString()) : Optional.empty();
    }

    private static int readU16(byte[] data, int pos) {
        return ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
    }
}
