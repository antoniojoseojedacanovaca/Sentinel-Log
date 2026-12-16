package com.cano.sentinel;

import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ThreatDetector {
    // Regex precompiladas una sola vez para no saturar CPU ni Garbage Collector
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

    private static final int BRUTE_FORCE_THRESHOLD = 5;
    private static final long WINDOW_MS = 60_000L; // Ventana temporal de 60 segundos

    private final ConcurrentHashMap<String, Deque<Long>> failedAttempts = new ConcurrentHashMap<>();

    public List<Alert> analyzeLine(String line) {
        List<Alert> detected = new ArrayList<>();
        String ip = extractIp(line);

        if (SQLI_PATTERN.matcher(line).find()) {
            detected.add(new Alert(ip, "SQL_INJECTION", "CRITICAL", line));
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

        // Purgar eventos fuera de la ventana temporal
        while (!timestamps.isEmpty() && (now - timestamps.peekFirst()) > WINDOW_MS) {
            timestamps.pollFirst();
        }
        return timestamps.size() >= BRUTE_FORCE_THRESHOLD;
    }

    private String extractIp(String line) {
        Matcher m = IP_PATTERN.matcher(line);
        return m.find() ? m.group(1) : "UNKNOWN";
    }
}
