package com.cano.sentinel;

import java.io.FileWriter;
import java.io.IOException;
import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class DatabaseManager {
    private final String dbUrl;

    public DatabaseManager(String dbPath) {
        this.dbUrl = "jdbc:sqlite:" + dbPath;
        initDatabase();
    }

    private void initDatabase() {
        String sql = """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                raw_log TEXT NOT NULL
            );
            """;
        try (Connection conn = DriverManager.getConnection(dbUrl);
             Statement stmt = conn.createStatement()) {
            stmt.execute(sql);
        } catch (SQLException e) {
            System.err.println("[DB ERROR] No se pudo inicializar SQLite: " + e.getMessage());
        }
    }

    // synchronized evita errores SQLITE_BUSY cuando varios hilos escriben a la vez
    public synchronized void saveAlert(Alert alert) {
        String sql = "INSERT INTO alerts (timestamp, source_ip, attack_type, severity, raw_log) VALUES (?, ?, ?, ?, ?)";
        try (Connection conn = DriverManager.getConnection(dbUrl);
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setString(1, alert.getTimestamp());
            pstmt.setString(2, alert.getSourceIp());
            pstmt.setString(3, alert.getAttackType());
            pstmt.setString(4, alert.getSeverity());
            pstmt.setString(5, alert.getRawLog());
            pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("[DB ERROR] Fallo al guardar alerta: " + e.getMessage());
        }
    }

    public void exportToJson(String outputPath) {
        List<Alert> alerts = new ArrayList<>();
        String sql = "SELECT timestamp, source_ip, attack_type, severity, raw_log FROM alerts ORDER BY id ASC";

        try (Connection conn = DriverManager.getConnection(dbUrl);
             PreparedStatement pstmt = conn.prepareStatement(sql);
             ResultSet rs = pstmt.executeQuery()) {
            while (rs.next()) {
                alerts.add(new Alert(
                        rs.getString("timestamp"),
                        rs.getString("source_ip"),
                        rs.getString("attack_type"),
                        rs.getString("severity"),
                        rs.getString("raw_log")
                ));
            }
        } catch (SQLException e) {
            System.err.println("[DB ERROR] Fallo al leer alertas: " + e.getMessage());
            return;
        }

        try (FileWriter writer = new FileWriter(outputPath)) {
            writer.write("[\n");
            for (int i = 0; i < alerts.size(); i++) {
                writer.write(alerts.get(i).toJson());
                if (i < alerts.size() - 1) writer.write(",");
                writer.write("\n");
            }
            writer.write("]\n");
            System.out.println("[INFO] Alertas exportadas a " + outputPath);
        } catch (IOException e) {
            System.err.println("[IO ERROR] No se pudo escribir el JSON: " + e.getMessage());
        }
    }
}
