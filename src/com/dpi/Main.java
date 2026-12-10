package com.dpi;

/**
 * CLI entry point for the Java DPI Engine.
 */
public class Main {
    private static void printUsage() {
        System.out.println("""
                
                ╔══════════════════════════════════════════════════════════════╗
                ║                  DPI ENGINE v1.0 (Java)                      ║
                ║               Deep Packet Inspection System                  ║
                ╚══════════════════════════════════════════════════════════════╝
                
                Usage: java -cp out com.dpi.Main <input.pcap> <output.pcap> [options]
                
                Options:
                  --block-ip <ip>        Block packets from source IP
                  --block-app <app>      Block application (e.g., YouTube, Facebook)
                  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
                  --rules <file>         Load blocking rules from file
                  --lbs <n>              Number of load balancer threads (default: 2)
                  --fps <n>              FP threads per LB (default: 2)
                  --verbose              Enable verbose output
                """);
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        DPIEngine.Config config = new DPIEngine.Config();
        DPIEngine engine = new DPIEngine(config);

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "--block-ip" -> {
                    if (i + 1 < args.length) engine.getRuleManager().blockIp(args[++i]);
                }
                case "--block-app" -> {
                    if (i + 1 < args.length) {
                        AppType app = AppType.fromString(args[++i]);
                        if (app != AppType.UNKNOWN) engine.getRuleManager().blockApp(app);
                    }
                }
                case "--block-domain" -> {
                    if (i + 1 < args.length) engine.getRuleManager().blockDomain(args[++i]);
                }
                case "--rules" -> {
                    if (i + 1 < args.length) engine.getRuleManager().loadRules(args[++i]);
                }
                case "--lbs" -> {
                    if (i + 1 < args.length) config.numLoadBalancers = Integer.parseInt(args[++i]);
                }
                case "--fps" -> {
                    if (i + 1 < args.length) config.fpsPerLb = Integer.parseInt(args[++i]);
                }
                case "--verbose" -> config.verbose = true;
                default -> System.err.println("Unknown option: " + arg);
            }
        }

        long startMs = System.currentTimeMillis();
        boolean ok = engine.processFile(inputFile, outputFile);
        long elapsedMs = System.currentTimeMillis() - startMs;

        if (!ok) {
            System.err.println("DPI processing failed.");
            System.exit(1);
        }

        System.out.println(engine.generateReport());
        System.out.println("Processed in " + elapsedMs + " ms. Output written to: " + outputFile);
    }
}
