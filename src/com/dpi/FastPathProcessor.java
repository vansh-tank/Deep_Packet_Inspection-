package com.dpi;

import java.util.Optional;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Fast Path Processor thread: performs DPI, SNI/HTTP/DNS extraction,
 * connection tracking, rule matching, and forwards or drops packets.
 */
public class FastPathProcessor implements Runnable {
    private final int fpId;
    private final BlockingQueue<PacketJob> inputQueue;
    private final BlockingQueue<PacketJob> outputQueue;
    private final RuleManager ruleManager;
    private final DPIStats stats;
    private final ConnectionTracker tracker = new ConnectionTracker();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final boolean verbose;
    private Thread thread;

    public FastPathProcessor(int fpId, int queueSize, BlockingQueue<PacketJob> outputQueue,
                             RuleManager ruleManager, DPIStats stats, boolean verbose) {
        this.fpId = fpId;
        this.inputQueue = new LinkedBlockingQueue<>(queueSize);
        this.outputQueue = outputQueue;
        this.ruleManager = ruleManager;
        this.stats = stats;
        this.verbose = verbose;
    }

    public void start() {
        if (running.compareAndSet(false, true)) {
            thread = new Thread(this, "FP-" + fpId);
            thread.start();
        }
    }

    public void stop() {
        running.set(false);
    }

    public void join() throws InterruptedException {
        if (thread != null) {
            thread.join();
        }
    }

    public void enqueue(PacketJob job) throws InterruptedException {
        inputQueue.put(job);
    }

    public ConnectionTracker getTracker() {
        return tracker;
    }

    @Override
    public void run() {
        while (running.get() || !inputQueue.isEmpty()) {
            try {
                PacketJob job = inputQueue.poll(50, TimeUnit.MILLISECONDS);
                if (job != null) {
                    processPacket(job);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    private void processPacket(PacketJob job) throws InterruptedException {
        Connection conn = tracker.getOrCreate(job.tuple);
        conn.lastSeenMs = System.currentTimeMillis();
        conn.packetsIn++;
        conn.bytesIn += job.data.length;

        // Classify if not yet classified
        if (conn.appType == AppType.UNKNOWN || conn.appType == AppType.HTTPS || conn.appType == AppType.HTTP) {
            classifyPacket(job, conn);
        }

        stats.incrementApp(conn.appType);

        if (conn.state == ConnectionState.BLOCKED) {
            stats.droppedPackets.incrementAndGet();
            return;
        }

        Optional<RuleManager.BlockReason> block = ruleManager.shouldBlock(
                job.tuple.srcIp, job.tuple.dstPort, conn.appType, conn.sni);

        if (block.isPresent()) {
            conn.state = ConnectionState.BLOCKED;
            conn.action = PacketAction.DROP;
            stats.droppedPackets.incrementAndGet();
            if (verbose) {
                System.out.println("[FP-" + fpId + "] DROPPED " + job.tuple +
                        " | Reason: " + block.get().type + " (" + block.get().detail + ")");
            }
            return;
        }

        stats.forwardedPackets.incrementAndGet();
        outputQueue.put(job);
    }

    private void classifyPacket(PacketJob job, Connection conn) {
        if (job.tuple.protocol == PacketParser.PROTO_TCP && job.payloadLength > 0) {
            Optional<String> sni = SniExtractor.extractTlsSni(job.data, job.payloadOffset, job.payloadLength);
            if (sni.isPresent()) {
                conn.sni = sni.get();
                conn.appType = AppType.fromSni(conn.sni);
                conn.state = ConnectionState.CLASSIFIED;
                return;
            }
            Optional<String> host = SniExtractor.extractHttpHost(job.data, job.payloadOffset, job.payloadLength);
            if (host.isPresent()) {
                conn.sni = host.get();
                conn.appType = AppType.fromSni(conn.sni);
                if (conn.appType == AppType.HTTPS) conn.appType = AppType.HTTP;
                conn.state = ConnectionState.CLASSIFIED;
                return;
            }
            if (job.tuple.dstPort == 443 || job.tuple.srcPort == 443) {
                conn.appType = AppType.HTTPS;
            } else if (job.tuple.dstPort == 80 || job.tuple.srcPort == 80) {
                conn.appType = AppType.HTTP;
            }
        } else if (job.tuple.protocol == PacketParser.PROTO_UDP) {
            if ((job.tuple.dstPort == 53 || job.tuple.srcPort == 53) && job.payloadLength > 0) {
                conn.appType = AppType.DNS;
                Optional<String> q = SniExtractor.extractDnsQuery(job.data, job.payloadOffset, job.payloadLength);
                q.ifPresent(s -> conn.sni = s);
                conn.state = ConnectionState.CLASSIFIED;
            } else if (job.tuple.dstPort == 443 || job.tuple.srcPort == 443) {
                conn.appType = AppType.QUIC;
            }
        }
    }
}
