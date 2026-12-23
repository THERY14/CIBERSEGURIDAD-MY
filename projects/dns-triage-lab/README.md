# DNS Triage Lab | Network Security

Laboratorio defensivo en Python para analizar registros DNS sintéticos, detectar patrones que merecen revisión y generar un informe JSON. Está diseñado para practicar investigación de red a nivel SOC L1.

## Conceptos

- DNS resuelve nombres de dominio. El cliente consulta a un resolvedor y la respuesta indica si el nombre existe o si hubo un error.
- NXDOMAIN significa que el nombre consultado no existe.
- Los registros DNS pueden aportar contexto para investigar errores de configuración, actividad automatizada o comportamiento sospechoso.

## Ejecutar

Requisitos: Python 3.10 o superior. No requiere dependencias externas, permisos especiales ni acceso a internet.

```bash
python dns_triage.py sample_dns.csv
python dns_triage.py sample_dns.csv --output findings.json
python -m unittest -v
```

Formato CSV: timestamp ISO 8601 con zona horaria, cliente, consulta DNS y código de respuesta. El programa normaliza la hora a UTC, los nombres a minúsculas y elimina el punto final del nombre.

## Reglas y resultados esperados

| Regla | Umbral del laboratorio | Acción |
|---|---|---|
| nxdomain_burst | Cinco nombres distintos con NXDOMAIN del mismo cliente en una ventana móvil de cinco minutos, inclusive | Prioridad provisional media. Revisar registros del resolvedor y del endpoint. |
| long_dns_label | Una etiqueta DNS con 40 caracteres o más | Prioridad provisional baja. Validar dominio y contexto de aplicación. |

La detección de ráfaga inicia un nuevo conteo para el cliente después de registrar un hallazgo. Los umbrales son heurísticas de aprendizaje y pueden producir falsos positivos.

El CSV contiene nueve eventos. El resultado esperado es una ráfaga de NXDOMAIN en lab-ws01 y una consulta con etiqueta larga en lab-ws03. El archivo no contiene tráfico real.

## Ejercicio de investigación

1. Ejecuta el analizador y revisa el JSON.
2. Identifica host, hora, consultas y regla para cada hallazgo.
3. Investiga una hipótesis benigna para cada caso (por ejemplo, errores de configuración o identificadores generados por una aplicación).
4. Cambia una entrada del CSV: repite el mismo dominio en lugar de consultar cinco distintos. Comprueba si la ráfaga deja de detectarse.
5. Redacta un ticket con hechos, hipótesis, evidencia adicional necesaria y acción recomendada.

### Ejemplo de ticket

**Activo:** lab-ws01. **Hora:** 09:05 UTC. **Prioridad provisional:** media.

Cinco consultas de dominios diferentes devolvieron NXDOMAIN entre 09:01 y 09:05 UTC. Este patrón podría deberse a errores de configuración o a comportamiento automatizado. Antes de escalar, solicitaría registros del resolvedor, inventario de aplicaciones y telemetría de procesos del equipo. Si las consultas provienen de un proceso inesperado y coinciden con otras alertas, escalaría el caso con esa evidencia.

## Limitaciones

El programa analiza CSV y no captura tráfico en vivo. No inspecciona registros de procesos ni payloads, no identifica malware y no calcula riesgo real de producción. Los datos sintéticos son exclusivamente para estudio y práctica.
