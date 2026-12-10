package com.dpi;

import java.util.Collection;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tracks active connections/flows per FastPathProcessor or globally.
 */
public class ConnectionTracker {
    private final Map<FiveTuple, Connection> connections = new ConcurrentHashMap<>();

    public Connection getOrCreate(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) return conn;

        Connection rev = connections.get(tuple.reverse());
        if (rev != null) return rev;

        return connections.computeIfAbsent(tuple, Connection::new);
    }

    public Collection<Connection> getAllConnections() {
        return connections.values();
    }

    public int size() {
        return connections.size();
    }
}
