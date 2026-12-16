package com.cano.sentinel;

import java.time.Instant;

public class Alert {
    private final String timestamp;
    private final String sourceIp;
    private final String attackType;
    private final String severity;
    private final String rawLog;

    public Alert(String sourceIp, String attackType, String severity, String rawLog) {
        this.timestamp = Instant.now().toString();
        this.sourceIp = sourceIp;
        this.attackType = attackType;
        this.severity = severity;
        this.rawLog = rawLog;
    }

    public Alert(String timestamp, String sourceIp, String attackType, String severity, String rawLog) {
        this.timestamp = timestamp;
        this.sourceIp = sourceIp;
        this.attackType = attackType;
        this.severity = severity;
        this.rawLog = rawLog;
    }

    public String getTimestamp() { return timestamp; }
    public String getSourceIp() { return sourceIp; }
    public String getAttackType() { return attackType; }
    public String getSeverity() { return severity; }
    public String getRawLog() { return rawLog; }

    public String toJson() {
        return String.format(
                "  {\"timestamp\": \"%s\", \"source_ip\": \"%s\", \"attack_type\": \"%s\", \"severity\": \"%s\", \"raw_log\": \"%s\"}",
                escape(timestamp), escape(sourceIp), escape(attackType), escape(severity), escape(rawLog)
        );
    }

    private String escape(String text) {
        if (text == null) return "";
        return text.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "");
    }
}

