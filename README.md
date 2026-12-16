# Sentinel-Log

> Estado: código en preparación. Este repositorio recoge el diseño del proyecto mientras termino de pulir el código para publicarlo.

Detector de intrusiones en tiempo real escrito en Java concurrente, con persistencia en SQLite vía JDBC. Analiza logs de servidor para detectar intentos de fuerza bruta, inyección SQL, XSS y escaneo de rutas.

## Qué detecta

- **Fuerza bruta:** múltiples intentos de acceso fallidos en una ventana corta.
- **Inyección SQL:** patrones típicos de SQLi en peticiones registradas.
- **XSS:** intentos de inyección de scripts en parámetros.
- **Escaneo de rutas:** sondeo de rutas sensibles o inexistentes.

## Tecnología

- Java (concurrencia)
- SQLite
- JDBC

## Qué aprendí

- Procesamiento concurrente de eventos en Java.
- Diseño de reglas de detección sobre logs.
- Persistencia de alertas con JDBC/SQLite.
