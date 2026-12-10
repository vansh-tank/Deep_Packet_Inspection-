package com.dpi;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * DPI Engine - Main orchestrator.
 *
 * Architecture:
 *   PCAP Reader -> Load Balancers (LB0..LBn) -> Fast Path Processors (FP0..FPm) -> Output Writer
 */
public class DPIEngine {
    public static class Config {
        public int numLoadBalancers = 2;
        public int fpsPerLb = 2;
        public int queueSize = 10000;
        public String rulesFile = "";
        public boolean verbose = false;
    }

    private final Config config;
    private final RuleManager ruleManager = new RuleManager();
    private final DPIStats stats = new DPIStats();
    private final BlockingQueue<PacketJob> outputQueue;
    private final List<FastPathProcessor> allFps = new ArrayList<>();
    private final List<LoadBalancer> lbs = new ArrayList<>();

    public DPIEngine(Config config) {
        this.config = config;
        this.outputQueue = new LinkedBlockingQueue<>(config.queueSize);
        if (config.rulesFile != null && !config.rulesFile.isEmpty()) {
            ruleManager.loadRules(config.rulesFile);
        }
    }

    public RuleManager getRuleManager() {
        return ruleManager;
    }

    public DPIStats getStats() {
        return stats;
    }

    public boolean processFile(String inputFile, String outputFile) {
        try (PcapReader reader = new PcapReader();
             PcapWriter writer = new PcapWriter()) {

            if (!reader.open(inputFile)) {
                return false;
            }
            if (!writer.open(outputFile, reader.getGlobalHeader())) {
                return false;
            }

            // Initialize FPs and LBs
            allFps.clear();
            lbs.clear();
            int fpId = 0;
            for (int lbIdx = 0; lbIdx < config.numLoadBalancers; lbIdx++) {
                List<FastPathProcessor> lbFps = new ArrayList<>();
                for (int j = 0; j < config.fpsPerLb; j++) {
                    FastPathProcessor fp = new FastPathProcessor(
                            fpId++, config.queueSize, outputQueue, ruleManager, stats, config.verbose);
                    lbFps.add(fp);
                    allFps.add(fp);
                }
                lbs.add(new LoadBalancer(lbIdx, config.queueSize, lbFps));
            }

            // Start Output Writer thread
            AtomicBoolean writerRunning = new AtomicBoolean(true);
            Thread writerThread = new Thread(() -> {
                while (writerRunning.get() || !outputQueue.isEmpty()) {
                    try {
                        PacketJob job = outputQueue.poll(50, TimeUnit.MILLISECONDS);
                        if (job != null) {
                            writer.writePacket(job);
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    } catch (IOException e) {
                        System.err.println("Error writing packet: " + e.getMessage());
                    }
                }
            }, "OutputWriter");

            for (FastPathProcessor fp : allFps) fp.start();
            for (LoadBalancer lb : lbs) lb.start();
            writerThread.start();

            // Read packets and dispatch to Load Balancers
            PcapReader.RawPacket raw = new PcapReader.RawPacket();
            ParsedPacket parsed = new ParsedPacket();
            int packetId = 0;

            while (reader.readNextPacket(raw)) {
                packetId++;
                stats.totalPackets.incrementAndGet();
                stats.totalBytes.addAndGet(raw.data.length);

                if (!PacketParser.parse(raw.data, parsed)) {
                    continue;
                }

                if (parsed.protocol == PacketParser.PROTO_TCP) {
                    stats.tcpPackets.incrementAndGet();
                } else if (parsed.protocol == PacketParser.PROTO_UDP) {
                    stats.udpPackets.incrementAndGet();
                }

                PacketJob job = new PacketJob();
                job.packetId = packetId;
                job.data = raw.data;
                job.tsSec = raw.tsSec;
                job.tsUsec = raw.tsUsec;
                job.ethOffset = parsed.ethOffset;
                job.ipOffset = parsed.ipOffset;
                job.transportOffset = parsed.transportOffset;
                job.payloadOffset = parsed.payloadOffset;
                job.payloadLength = parsed.payloadLength;
                job.tcpFlags = parsed.tcpFlags;
                job.tuple = new FiveTuple(
                        parsed.srcIp, parsed.dstIp, parsed.srcPort, parsed.dstPort, parsed.protocol);

                int lbIdx = Math.floorMod(job.tuple.hashCode(), lbs.size());
                lbs.get(lbIdx).enqueue(job);
            }

            // Graceful shutdown in pipeline order
            for (LoadBalancer lb : lbs) lb.stop();
            for (LoadBalancer lb : lbs) lb.join();

            for (FastPathProcessor fp : allFps) fp.stop();
            for (FastPathProcessor fp : allFps) fp.join();

            writerRunning.set(false);
            writerThread.join();

            long totalConns = 0;
            for (FastPathProcessor fp : allFps) {
                totalConns += fp.getTracker().size();
            }
            stats.activeConnections.set(totalConns);

            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    public String generateReport() {
        StringBuilder sb = new StringBuilder();
        sb.append("\n==================== DPI ENGINE REPORT ====================\n");
        sb.append("Total Packets:      ").append(stats.totalPackets.get()).append('\n');
        sb.append("Total Bytes:        ").append(stats.totalBytes.get()).append('\n');
        sb.append("TCP Packets:        ").append(stats.tcpPackets.get()).append('\n');
        sb.append("UDP Packets:        ").append(stats.udpPackets.get()).append('\n');
        sb.append("Forwarded Packets:  ").append(stats.forwardedPackets.get()).append('\n');
        sb.append("Dropped Packets:    ").append(stats.droppedPackets.get()).append('\n');
        sb.append("Tracked Flows:      ").append(stats.activeConnections.get()).append('\n');
        sb.append("\n--- Application Breakdown ---\n");
        for (Map.Entry<AppType, AtomicLong> entry : stats.getAppCounts().entrySet()) {
            long count = entry.getValue().get();
            if (count > 0) {
                sb.append(String.format("  %-15s : %d%n", entry.getKey().getDisplayName(), count));
            }
        }
        sb.append("===========================================================\n");
        return sb.toString();
    }
}
