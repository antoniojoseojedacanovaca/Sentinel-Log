package com.cano.sentinel;

import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ThreatDetector {
    private static final Pattern IP_PATTERN = Pattern.compile("^(\\d{1,3}(?:\\.\\d{1,3}){3})");
    private static final Pattern SQLI_PATTERN = Pattern.compile(
            "(?i)(union\\s+select|or\\s+1=1|drop\\s+table|--|;\\s*select|'|%27|%20or%20)"
    );
    private static final Pattern XSS_PATTERN = Pattern.compile(
            "(?i)(<script|javascript:|onerror=|onload=|%3cscript)"
    );
    private static final Pattern FUZZING_PATTERN = Pattern.compile(
            "(?i)(\\.\\./|/etc/passwd|/wp-admin|/\\.env|/phpmyadmin|/\\.git)"
    );
    private static final Pattern AUTH_FAIL_PATTERN = Pattern.compile("\"\\s+(401|403)\\s+");

    private static final Pattern CMD_INJECTION_PATTERN = Pattern.compile(
            "(?i)(;\\s*(ls|cat|whoami|id|uname|wget|curl)|\\|\\s*(sh|bash|cmd)|\\$\\()"
    );


    private final int bruteForceThreshold;
    private final long windowMs;
    private final ConcurrentHashMap<String, Deque<Long>> failedAttempts = new ConcurrentHashMap<>();

    // Constructor por defecto (para mantener compatibilidad con los tests)
    public ThreatDetector() {
        this(5, 60_000L);
    }

    // Constructor configurable desde config.properties
    public ThreatDetector(int bruteForceThreshold, long windowMs) {
        this.bruteForceThreshold = bruteForceThreshold;
        this.windowMs = windowMs;
    }

    public List<Alert> analyzeLine(String line) {
        List<Alert> detected = new ArrayList<>();
        String ip = extractIp(line);

        if (SQLI_PATTERN.matcher(line).find()) {
            detected.add(new Alert(ip, "SQL_INJECTION", "CRITICAL", line));
        }
        if (CMD_INJECTION_PATTERN.matcher(line).find()) {
            detected.add(new Alert(ip, "COMMAND_INJECTION", "CRITICAL", line));
        }
        if (XSS_PATTERN.matcher(line).find()) {
            detected.add(new Alert(ip, "XSS_ATTEMPT", "HIGH", line));
        }
        if (FUZZING_PATTERN.matcher(line).find()) {
            detected.add(new Alert(ip, "PATH_FUZZING_OR_TRAVERSAL", "MEDIUM", line));
        }
        if (AUTH_FAIL_PATTERN.matcher(line).find() && isBruteForce(ip)) {
            detected.add(new Alert(ip, "BRUTE_FORCE", "HIGH", line));
        }


        return detected;
    }

    private boolean isBruteForce(String ip) {
        long now = System.currentTimeMillis();
        Deque<Long> timestamps = failedAttempts.computeIfAbsent(ip, k -> new ConcurrentLinkedDeque<>());
        timestamps.addLast(now);

        while (!timestamps.isEmpty() && (now - timestamps.peekFirst()) > windowMs) {
            timestamps.pollFirst();
        }
        return timestamps.size() >= bruteForceThreshold;
    }

    /**
     * Purga entradas caducadas del ConcurrentHashMap para evitar fugas de memoria (Memory Leak)
     * ante ataques distribuidos desde miles de IPs distintas.
     */
    public int cleanupStaleEntries() {
        long now = System.currentTimeMillis();
        int removedIps = 0;

        for (var entry : failedAttempts.entrySet()) {
            Deque<Long> timestamps = entry.getValue();
            while (!timestamps.isEmpty() && (now - timestamps.peekFirst()) > windowMs) {
                timestamps.pollFirst();
            }
            if (timestamps.isEmpty()) {
                // remove(clave, valor) es atómico y evita borrar si otro hilo acaba de insertar algo
                if (failedAttempts.remove(entry.getKey(), timestamps)) {
                    removedIps++;
                }
            }
        }
        return removedIps;
    }

    public int getTrackedIpsCount() {
        return failedAttempts.size();
    }

    private String extractIp(String line) {
        Matcher m = IP_PATTERN.matcher(line);
        return m.find() ? m.group(1) : "UNKNOWN";
    }
}
