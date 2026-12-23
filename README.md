# Sentinel-Log

Motor de análisis de logs en tiempo real escrito en **Java 17** con procesamiento concurrente, persistencia en **SQLite** mediante **JDBC**, configuración externa (`config.properties`), purga periódica de memoria y pruebas unitarias con **JUnit 5**.

## Qué detecta y hace

* **Inyección SQL (`SQL_INJECTION`):** Detecta patrones habituales en peticiones HTTP.
* **XSS (`XSS_ATTEMPT`):** Identifica intentos de inyección de scripts o eventos en la petición.
* **Escaneo de rutas / *Path Traversal* (`PATH_FUZZING_OR_TRAVERSAL`):** Señala rutas sensibles o saltos de directorio.
* **Fuerza bruta (`BRUTE_FORCE`):** Contabiliza respuestas `401` o `403` por IP dentro de una ventana temporal configurable.
* **Inyección de comandos (`COMMAND_INJECTION`):** Detecta inyecciones de comandos.
* **Persistencia y exportación:** Guarda alertas con `PreparedStatement` en SQLite y exporta un informe en JSON al detener el proceso.
* **Control de memoria:** Limpia entradas caducadas de IPs inactivas de forma periódica para evitar crecimiento indefinido en memoria.

## Requisitos y ejecución

* **JDK 17** y **Maven**.
* Copia `config.example.properties` a `config.properties` y ajusta ahí las rutas, los umbrales y los tiempos.

Para arrancar la aplicación:

* En Windows, ejecuta `run.bat`.
* En Linux y macOS, ejecuta `./run.sh`.

Para ejecutar los tests unitarios:

```bash
mvn test
