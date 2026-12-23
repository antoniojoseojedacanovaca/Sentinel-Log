package com.cano.sentinel;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.file.Path;
import java.nio.file.Files;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class Main {
    private static volatile boolean running = true;

    public static void main(String[] args) {
        Path configPath = resolveConfigPath(args);
        Properties config = loadConfig(configPath);

        String logPath = config.getProperty("log.path", "access.log");
        String dbPath = config.getProperty("db.path", "sentinel_alerts.db");
        String jsonExportPath = config.getProperty("json.export.path", "alerts_report.json");
        int threshold = Integer.parseInt(config.getProperty("bruteforce.threshold", "5"));
        long windowMs = Long.parseLong(config.getProperty("bruteforce.window.seconds", "60")) * 1000L;
        long cleanupIntervalSec = Long.parseLong(config.getProperty("memory.cleanup.interval.seconds", "300"));

        DatabaseManager db = new DatabaseManager(dbPath);
        ThreatDetector detector = new ThreatDetector(threshold, windowMs);
        ExecutorService workerPool = Executors.newFixedThreadPool(Runtime.getRuntime().availableProcessors());
        ScheduledExecutorService janitorScheduler = Executors.newSingleThreadScheduledExecutor();

        // Hilo programado para liberar RAM periódicamente
        janitorScheduler.scheduleAtFixedRate(() -> {
            int purged = detector.cleanupStaleEntries();
            if (purged > 0) {
                System.out.printf("[GC-MEM] Purgadas %d IPs inactivas de memoria.%n", purged);
            }
        }, cleanupIntervalSec, cleanupIntervalSec, TimeUnit.SECONDS);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("\n[INFO] Deteniendo Sentinel-Log...");
            running = false;
            janitorScheduler.shutdownNow();
            workerPool.shutdown();
            try {
                if (!workerPool.awaitTermination(5, TimeUnit.SECONDS)) {
                    workerPool.shutdownNow();
                }
            } catch (InterruptedException e) {
                workerPool.shutdownNow();
            }
            db.exportToJson(jsonExportPath);
        }));

        File logFile = new File(logPath);
        // [PERSONALIZA AQUÍ] Cambia el banner de arranque por el tuyo propio
        System.out.println("=== SENTINEL-LOG v1.1 | Motor IDS Activo ===");
        System.out.printf("[CFG] Umbral Fuerza Bruta: %d intentos en %d s | Limpieza RAM cada %d s%n",
                threshold, windowMs / 1000, cleanupIntervalSec);
        System.out.println("[INFO] Monitorizando: " + logFile.getAbsolutePath());

        long filePointer = 0;
        while (running) {
            try {
                if (!logFile.exists()) {
                    Thread.sleep(1000);
                    continue;
                }
                long fileLength = logFile.length();
                if (fileLength < filePointer) {
                    filePointer = 0;
                }
                if (fileLength > filePointer) {
                    try (RandomAccessFile raf = new RandomAccessFile(logFile, "r")) {
                        raf.seek(filePointer);
                        String line;
                        while ((line = raf.readLine()) != null) {
                            final String currentLine = line;
                            workerPool.submit(() -> {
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

    private static Properties loadConfig(Path configPath) {
        Properties props = new Properties();
        if(!Files.exists(configPath)){
            System.err.println("[ERROR] Archivo de configuración no encontrado en: " + configPath);
            System.err.println("[INFO] Copia 'config.example.properties' como 'config.properties' y ajusta tus rutas.");
            System.exit(1);
        }
        if(!Files.isRegularFile(configPath)){
            System.err.println("[ERROR] La ruta de configuración no es un archivo válido (puede ser una carpeta): " + configPath);
            System.exit(1);
        }
        if(!Files.isReadable(configPath)){
            System.err.println("[ERROR] Sin permisos de lectura para el archivo de configuración: " + configPath);
            System.exit(1);
        }
        try (InputStream is = Files.newInputStream(configPath)) {
            props.load(is);
            System.err.println("[CFG] Configuración cargada desde: " + configPath);
        } catch (IOException e) {
            System.err.println("[ERROR] Error de E/S leyendo " + configPath + ": " + e.getMessage());
            System.exit(1);
        }
        return props;
    }

    private static Path resolveConfigPath(String[] args){
        for (int i = 0; i < args.length; i++) {
            if ("--config".equals(args[i])){
                if(i + 1 >= args.length || args[i+1].isBlank()) {
                    System.err.println("[ERROR] El argumento --config se ha escrito pero falta la ruta del archivo o está vacía.");
                    System.err.println("Uso: java -jar sentinel-log-1.0.0.jar [--config RUTA]");
                    System.exit(1);
                }
                return Path.of(args[i+1]).toAbsolutePath().normalize();
            }
        }
        return Path.of("config.properties").toAbsolutePath().normalize();
    }
}
