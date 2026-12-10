package com.dpi;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Thread-safe blocking rule manager (IPs, Apps, Domains, Ports).
 */
public class RuleManager {
    public enum BlockType {
        IP, APP, DOMAIN, PORT
    }

    public static class BlockReason {
        public final BlockType type;
        public final String detail;

        public BlockReason(BlockType type, String detail) {
            this.type = type;
            this.detail = detail;
        }
    }

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private final Set<Integer> blockedIps = new HashSet<>();
    private final Set<AppType> blockedApps = EnumSet.noneOf(AppType.class);
    private final List<String> blockedDomains = new ArrayList<>();
    private final Set<Integer> blockedPorts = new HashSet<>();

    public void blockIp(String ip) {
        int addr = FiveTuple.parseIp(ip);
        lock.writeLock().lock();
        try {
            blockedIps.add(addr);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public void unblockIp(String ip) {
        int addr = FiveTuple.parseIp(ip);
        lock.writeLock().lock();
        try {
            blockedIps.remove(addr);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public void blockApp(AppType app) {
        if (app == null || app == AppType.UNKNOWN) return;
        lock.writeLock().lock();
        try {
            blockedApps.add(app);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public void unblockApp(AppType app) {
        lock.writeLock().lock();
        try {
            blockedApps.remove(app);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public void blockDomain(String domain) {
        if (domain == null || domain.trim().isEmpty()) return;
        String norm = domain.trim().toLowerCase();
        lock.writeLock().lock();
        try {
            if (!blockedDomains.contains(norm)) {
                blockedDomains.add(norm);
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    public void unblockDomain(String domain) {
        if (domain == null) return;
        String norm = domain.trim().toLowerCase();
        lock.writeLock().lock();
        try {
            blockedDomains.remove(norm);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public void blockPort(int port) {
        lock.writeLock().lock();
        try {
            blockedPorts.add(port & 0xFFFF);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
        lock.readLock().lock();
        try {
            if (blockedIps.contains(srcIp)) {
                return Optional.of(new BlockReason(BlockType.IP, FiveTuple.ipToString(srcIp)));
            }
            if (blockedPorts.contains(dstPort & 0xFFFF)) {
                return Optional.of(new BlockReason(BlockType.PORT, String.valueOf(dstPort)));
            }
            if (app != null && blockedApps.contains(app)) {
                return Optional.of(new BlockReason(BlockType.APP, app.getDisplayName()));
            }
            if (domain != null && !domain.isEmpty()) {
                String lowerDom = domain.toLowerCase();
                for (String pattern : blockedDomains) {
                    if (matchesDomain(lowerDom, pattern)) {
                        return Optional.of(new BlockReason(BlockType.DOMAIN, domain));
                    }
                }
            }
            return Optional.empty();
        } finally {
            lock.readLock().unlock();
        }
    }

    private static boolean matchesDomain(String domain, String pattern) {
        if (pattern.startsWith("*.")) {
            String suffix = pattern.substring(1); // ".example.com"
            String bare = pattern.substring(2);   // "example.com"
            return domain.equals(bare) || domain.endsWith(suffix);
        }
        return domain.equals(pattern) || domain.endsWith("." + pattern);
    }

    public boolean loadRules(String filename) {
        try (BufferedReader br = new BufferedReader(new FileReader(filename))) {
            String line;
            String section = "";
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                if (line.startsWith("[") && line.endsWith("]")) {
                    section = line.substring(1, line.length() - 1).toUpperCase();
                    continue;
                }
                switch (section) {
                    case "BLOCKED_IPS" -> blockIp(line);
                    case "BLOCKED_APPS" -> {
                        AppType app = AppType.fromString(line);
                        if (app != AppType.UNKNOWN) blockApp(app);
                    }
                    case "BLOCKED_DOMAINS" -> blockDomain(line);
                    case "BLOCKED_PORTS" -> blockPort(Integer.parseInt(line));
                    default -> {
                        // Also support key=value or prefix format
                        if (line.startsWith("ip:")) blockIp(line.substring(3));
                        else if (line.startsWith("app:")) blockApp(AppType.fromString(line.substring(4)));
                        else if (line.startsWith("domain:")) blockDomain(line.substring(7));
                        else if (line.startsWith("port:")) blockPort(Integer.parseInt(line.substring(5)));
                    }
                }
            }
            return true;
        } catch (IOException | NumberFormatException e) {
            System.err.println("Error loading rules from " + filename + ": " + e.getMessage());
            return false;
        }
    }

    public boolean saveRules(String filename) {
        lock.readLock().lock();
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("[BLOCKED_IPS]");
            for (int ip : blockedIps) pw.println(FiveTuple.ipToString(ip));
            pw.println("\n[BLOCKED_APPS]");
            for (AppType app : blockedApps) pw.println(app.getDisplayName());
            pw.println("\n[BLOCKED_DOMAINS]");
            for (String dom : blockedDomains) pw.println(dom);
            pw.println("\n[BLOCKED_PORTS]");
            for (int port : blockedPorts) pw.println(port);
            return true;
        } catch (IOException e) {
            System.err.println("Error saving rules to " + filename + ": " + e.getMessage());
            return false;
        } finally {
            lock.readLock().unlock();
        }
    }
}
