package com.cano.sentinel;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public class Main {
    private static volatile boolean running = true;

    public static void main(String[] args) {
        String logPath = args.length > 0 ? args[0] : "access.log";
        String dbPath = "sentinel_alerts.db";
        String jsonExportPath = "alerts_report.json";

        DatabaseManager db = new DatabaseManager(dbPath);
        ThreatDetector detector = new ThreatDetector();
        ExecutorService pool = Executors.newFixedThreadPool(Runtime.getRuntime().availableProcessors());

        // Cierre limpio al pulsar Ctrl+C
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("\n[INFO] Deteniendo Sentinel-Log...");
            running = false;
            pool.shutdown();
            try {
                if (!pool.awaitTermination(5, TimeUnit.SECONDS)) {
                    pool.shutdownNow();
                }
            } catch (InterruptedException e) {
                pool.shutdownNow();
            }
            db.exportToJson(jsonExportPath);
        }));

        File logFile = new File(logPath);
        System.out.println("[INFO] Monitorizando en tiempo real: " + logFile.getAbsolutePath());

        long filePointer = 0;
        while (running) {
            try {
                if (!logFile.exists()) {
                    Thread.sleep(1000);
                    continue;
                }
                long fileLength = logFile.length();
                if (fileLength < filePointer) {
                    // El archivo rotó o se truncó
                    filePointer = 0;
                }
                if (fileLength > filePointer) {
                    try (RandomAccessFile raf = new RandomAccessFile(logFile, "r")) {
                        raf.seek(filePointer);
                        String line;
                        while ((line = raf.readLine()) != null) {
                            final String currentLine = line;
                            pool.submit(() -> {
                                List<Alert> alerts = detector.analyzeLine(currentLine);
                                for (Alert alert : alerts) {
                                    System.out.printf("[%s] %s desde %s%n",
                                            alert.getSeverity(), alert.getAttackType(), alert.getSourceIp());
                                    db.saveAlert(alert);
                                }
                            });
                        }
                        filePointer = raf.getFilePointer();
                    }
                }
                Thread.sleep(500);
            } catch (IOException | InterruptedException e) {
                System.err.println("[ERROR] Lectura de log interrumpida: " + e.getMessage());
            }
        }
    }
}

