package com.dpi;

import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Load Balancer thread: distributes packets to its pool of FastPathProcessors
 * using consistent 5-tuple hashing.
 */
public class LoadBalancer implements Runnable {
    private final int lbId;
    private final BlockingQueue<PacketJob> inputQueue;
    private final List<FastPathProcessor> fps;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public LoadBalancer(int lbId, int queueSize, List<FastPathProcessor> fps) {
        this.lbId = lbId;
        this.inputQueue = new LinkedBlockingQueue<>(queueSize);
        this.fps = fps;
    }

    public void start() {
        if (running.compareAndSet(false, true)) {
            thread = new Thread(this, "LB-" + lbId);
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

    @Override
    public void run() {
        while (running.get() || !inputQueue.isEmpty()) {
            try {
                PacketJob job = inputQueue.poll(50, TimeUnit.MILLISECONDS);
                if (job != null) {
                    int idx = Math.floorMod(job.tuple.hashCode(), fps.size());
                    fps.get(idx).enqueue(job);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }
}
