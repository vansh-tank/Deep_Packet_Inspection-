package com.dpi;

import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe DPI statistics.
 */
public class DPIStats {
    public final AtomicLong totalPackets = new AtomicLong();
    public final AtomicLong totalBytes = new AtomicLong();
    public final AtomicLong forwardedPackets = new AtomicLong();
    public final AtomicLong droppedPackets = new AtomicLong();
    public final AtomicLong tcpPackets = new AtomicLong();
    public final AtomicLong udpPackets = new AtomicLong();
    public final AtomicLong activeConnections = new AtomicLong();

    private final Map<AppType, AtomicLong> appCounts = new EnumMap<>(AppType.class);

    public DPIStats() {
        for (AppType app : AppType.values()) {
            appCounts.put(app, new AtomicLong());
        }
    }

    public void incrementApp(AppType app) {
        appCounts.get(app).incrementAndGet();
    }

    public long getAppCount(AppType app) {
        return appCounts.get(app).get();
    }

    public Map<AppType, AtomicLong> getAppCounts() {
        return appCounts;
    }
}
