package com.cano.sentinel;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class ThreatDetectorTest {

    @Test
    void ignorarTraficoNormal(){
        ThreatDetector detector = new ThreatDetector();
        String queryTest = "192.168.1.24 - - [15/Dec/2026:14:01:00 +0100] \"GET /contacto HTPP/1.1\" 200 1024";
        List<Alert> resultadoAnalisis = detector.analyzeLine(queryTest);
        assertTrue(resultadoAnalisis.isEmpty());
    }

    @Test
    void detectarSqlInjection(){
        ThreatDetector detector = new ThreatDetector();
        String queryTest = "192.168.1.24 - - [15/Dec/2026:14:09:00 +0100] \"POST /login?user=admin'\" 200 1024";
        List<Alert> resultado = detector.analyzeLine(queryTest);
        assertEquals(1, resultado.size());
        assertEquals("SQL_INJECTION", resultado.get(0).getAttackType());
        assertEquals("CRITICAL", resultado.get(0).getSeverity());
    }

    @Test
    void detectarAtaqueFuerzaBruta(){
        ThreatDetector detector = new ThreatDetector();
        String queryTest = "192.168.1.24 - - [15/Dec/2026:14:25:00 +0100] \"POST /login HTTP/1.1\" 401 1024";
        for (int i = 0; i < 4; i++){
            List<Alert> resultado = detector.analyzeLine(queryTest);
            assertTrue(resultado.isEmpty());
        }
        List<Alert> resultado = detector.analyzeLine(queryTest);
        assertEquals(1, resultado.size());
        assertEquals("BRUTE_FORCE", resultado.get(0).getAttackType());
        assertEquals("HIGH", resultado.get(0).getSeverity());
    }

    @Test
    void detectarInyeccionCMD(){
        ThreatDetector detector = new ThreatDetector();
        String queryTest = "192.168.1.24 - - [16/Dec/2026:14:32:00 +0100] \"POST /ejecutar?cmd=id;whoami HTTP/1.1\" 200 512";
        List<Alert> resultado = detector.analyzeLine(queryTest);
        assertEquals(1, resultado.size());
        assertEquals("COMMAND_INJECTION", resultado.get(0).getAttackType());
        assertEquals("CRITICAL", resultado.get(0).getSeverity());
    }
}
